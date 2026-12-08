-- =====================================================================
-- Carte de fidélité digitale — schéma Supabase (PostgreSQL)
-- Tables : merchants, merchant_staff, customers, loyalty_cards, transactions
-- RLS : un client ne lit que sa carte ; le staff d'un commerce ne modifie
--       que les cartes de son établissement.
-- À coller dans Supabase > SQL Editor.
-- =====================================================================

create extension if not exists "pgcrypto";

-- ---------- Commerces ----------
create table public.merchants (
  id              uuid primary key default gen_random_uuid(),
  owner_id        uuid not null references auth.users(id) on delete cascade,
  name            text not null,
  slug            text unique not null,
  stamps_required int  not null default 5 check (stamps_required between 3 and 30),
  reward_label    text not null default '50% off',
  member_perk     text not null default '',
  card_color      text not null default '#2F4A3A',
  accent_color    text not null default '#D9A38A',
  created_at      timestamptz not null default now()
);

-- Comptes staff (scanners) rattachés à un commerce
create table public.merchant_staff (
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  user_id     uuid not null references auth.users(id) on delete cascade,
  role        text not null default 'staff' check (role in ('owner','staff')),
  created_at  timestamptz not null default now(),
  primary key (merchant_id, user_id)
);

-- ---------- Clients ----------
create table public.customers (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid unique references auth.users(id) on delete cascade,
  full_name   text not null,
  email       text,
  phone       text,
  -- identifiant unique affiché sous le QR code (ex. NS-7F3K2)
  public_code text unique not null default ('NS-' || upper(substr(encode(gen_random_bytes(4),'hex'),1,5))),
  created_at  timestamptz not null default now()
);

-- ---------- Cartes (1 par client et par commerce) ----------
create table public.loyalty_cards (
  id               uuid primary key default gen_random_uuid(),
  merchant_id      uuid not null references public.merchants(id) on delete cascade,
  customer_id      uuid not null references public.customers(id) on delete cascade,
  stamps           int  not null default 0 check (stamps >= 0),
  rewards_redeemed int  not null default 0 check (rewards_redeemed >= 0),
  last_visit_at    timestamptz,
  created_at       timestamptz not null default now(),
  unique (merchant_id, customer_id)
);

-- ---------- Historique ----------
create table public.transactions (
  id          uuid primary key default gen_random_uuid(),
  card_id     uuid not null references public.loyalty_cards(id) on delete cascade,
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  type        text not null check (type in ('join','stamp','reward')),
  quantity    int  not null default 0,
  staff_id    uuid references auth.users(id),
  created_at  timestamptz not null default now()
);

create index on public.loyalty_cards (merchant_id);
create index on public.transactions (merchant_id, created_at desc);
create index on public.transactions (card_id, created_at desc);

-- ---------- Fonctions d'aide (security definer = pas de récursion RLS) ----------
create or replace function public.is_merchant_staff(m uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from merchant_staff where merchant_id = m and user_id = auth.uid())
      or exists (select 1 from merchants where id = m and owner_id = auth.uid());
$$;

create or replace function public.my_customer_id()
returns uuid language sql stable security definer set search_path = public as $$
  select id from customers where user_id = auth.uid();
$$;

-- ---------- Actions atomiques appelées depuis l'interface staff ----------
-- +1 / +2 / +3 tampons (plafonné au nombre requis)
create or replace function public.add_stamps(p_card uuid, p_qty int)
returns public.loyalty_cards language plpgsql security definer set search_path = public as $$
declare c loyalty_cards; req int;
begin
  select * into c from loyalty_cards where id = p_card for update;
  if c.id is null then raise exception 'Carte introuvable'; end if;
  if not is_merchant_staff(c.merchant_id) then raise exception 'Accès refusé'; end if;
  if p_qty not between 1 and 3 then raise exception 'Quantité invalide'; end if;
  select stamps_required into req from merchants where id = c.merchant_id;
  update loyalty_cards set stamps = least(req, stamps + p_qty), last_visit_at = now()
   where id = p_card returning * into c;
  insert into transactions (card_id, merchant_id, type, quantity, staff_id)
  values (c.id, c.merchant_id, 'stamp', p_qty, auth.uid());
  return c;
end $$;

-- Valider la récompense (seulement si la carte est pleine)
create or replace function public.redeem_reward(p_card uuid)
returns public.loyalty_cards language plpgsql security definer set search_path = public as $$
declare c loyalty_cards; req int;
begin
  select * into c from loyalty_cards where id = p_card for update;
  if c.id is null then raise exception 'Carte introuvable'; end if;
  if not is_merchant_staff(c.merchant_id) then raise exception 'Accès refusé'; end if;
  select stamps_required into req from merchants where id = c.merchant_id;
  if c.stamps < req then raise exception 'Carte pas encore pleine'; end if;
  update loyalty_cards set stamps = 0, rewards_redeemed = rewards_redeemed + 1, last_visit_at = now()
   where id = p_card returning * into c;
  insert into transactions (card_id, merchant_id, type, quantity, staff_id)
  values (c.id, c.merchant_id, 'reward', 0, auth.uid());
  return c;
end $$;

-- Recherche d'un client par code (scan QR ou saisie manuelle), réservée au staff
create or replace function public.find_card_by_code(p_merchant uuid, p_code text)
returns table (card_id uuid, full_name text, public_code text, stamps int, rewards_redeemed int)
language sql stable security definer set search_path = public as $$
  select lc.id, cu.full_name, cu.public_code, lc.stamps, lc.rewards_redeemed
  from customers cu join loyalty_cards lc on lc.customer_id = cu.id
  where lc.merchant_id = p_merchant and upper(cu.public_code) = upper(trim(p_code))
    and is_merchant_staff(p_merchant);
$$;

-- ---------- Row Level Security ----------
alter table public.merchants      enable row level security;
alter table public.merchant_staff enable row level security;
alter table public.customers      enable row level security;
alter table public.loyalty_cards  enable row level security;
alter table public.transactions   enable row level security;

-- Commerces : lecture publique des infos d'affichage, modification par le propriétaire
create policy "merchants_read"   on public.merchants for select using (true);
create policy "merchants_owner"  on public.merchants for update using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy "merchants_insert" on public.merchants for insert with check (owner_id = auth.uid());

-- Staff : chacun voit son rattachement, le propriétaire gère son équipe
create policy "staff_self"  on public.merchant_staff for select using (user_id = auth.uid() or is_merchant_staff(merchant_id));
create policy "staff_owner" on public.merchant_staff for all
  using (exists (select 1 from merchants m where m.id = merchant_id and m.owner_id = auth.uid()))
  with check (exists (select 1 from merchants m where m.id = merchant_id and m.owner_id = auth.uid()));

-- Clients : chacun lit/modifie son profil ; le staff lit les clients de son commerce
create policy "customers_self" on public.customers for all using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "customers_staff_read" on public.customers for select using (
  exists (select 1 from loyalty_cards lc where lc.customer_id = customers.id and is_merchant_staff(lc.merchant_id)));

-- Cartes : le client lit SA carte ; le staff lit les cartes de SON commerce.
-- Les modifications passent uniquement par add_stamps / redeem_reward (aucune policy update directe).
create policy "cards_customer_read" on public.loyalty_cards for select using (customer_id = my_customer_id());
create policy "cards_staff_read"    on public.loyalty_cards for select using (is_merchant_staff(merchant_id));
create policy "cards_customer_join" on public.loyalty_cards for insert with check (customer_id = my_customer_id() and stamps = 0 and rewards_redeemed = 0);

-- Historique : le client lit le sien ; le staff lit celui de son commerce
create policy "tx_customer_read" on public.transactions for select using (
  exists (select 1 from loyalty_cards lc where lc.id = card_id and lc.customer_id = my_customer_id()));
create policy "tx_staff_read" on public.transactions for select using (is_merchant_staff(merchant_id));

-- ---------- Droits d'accès de l'API (les règles RLS ci-dessus filtrent ensuite les lignes) ----------
grant usage on schema public to anon, authenticated;
grant select on public.merchants to anon, authenticated;
grant insert, update on public.merchants to authenticated;
grant select, insert, update on public.customers to authenticated;
grant select, insert on public.loyalty_cards to authenticated;
grant select on public.transactions to authenticated;
grant select, insert, delete on public.merchant_staff to authenticated;
grant execute on function public.add_stamps(uuid,int), public.redeem_reward(uuid), public.find_card_by_code(uuid,text), public.is_merchant_staff(uuid), public.my_customer_id() to authenticated;
revoke execute on function public.add_stamps(uuid,int), public.redeem_reward(uuid), public.find_card_by_code(uuid,text) from anon, public;

-- ---------- Création automatique du profil client à l'inscription ----------
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into customers (user_id, full_name, email, phone)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name', 'Client'), new.email, new.phone)
  on conflict (user_id) do nothing;
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users for each row execute function public.handle_new_user();

-- Note : un compte commerçant/staff crée aussi une ligne customers via ce trigger ;
-- c'est sans effet sur les droits (le rôle staff vient de merchant_staff).
