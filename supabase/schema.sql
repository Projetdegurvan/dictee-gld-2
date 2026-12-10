-- Dictées GLD : schéma de la base Supabase
-- Les tables vivent dans le schéma privé "app" (non exposé par l'API).
-- Le navigateur n'appelle que les fonctions du schéma "public", qui vérifient un jeton de session.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists app;
revoke all on schema app from public, anon, authenticated;

create table if not exists app.accounts(
  id text primary key,
  role text not null check (role in ('eleve','enseignant')),
  pwd_hash text,
  level int not null default 1 check (level between 0 and 6),
  failed int not null default 0,
  locked_until timestamptz
);
create table if not exists app.sessions(
  token uuid primary key default gen_random_uuid(),
  account_id text not null references app.accounts(id) on delete cascade,
  expires_at timestamptz not null
);
create table if not exists app.dictations(
  id uuid primary key default gen_random_uuid(),
  level int not null check (level between 0 and 6),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 2000),
  hints text[] not null default '{}',
  created_at timestamptz not null default now()
);
create table if not exists app.results(
  id uuid primary key default gen_random_uuid(),
  account_id text not null references app.accounts(id) on delete cascade,
  dictation_id uuid references app.dictations(id) on delete set null,
  dictation_title text not null,
  created_at timestamptz not null default now(),
  score int not null check (score between 0 and 100),
  err int not null check (err >= 0),
  cats jsonb not null default '{}',
  miss text[] not null default '{}',
  ex jsonb not null default '[]'
);
create index if not exists results_account on app.results(account_id, created_at);
alter table app.accounts enable row level security;
alter table app.sessions enable row level security;
alter table app.dictations enable row level security;
alter table app.results enable row level security;

-- 31 élèves + l'enseignant (sans mot de passe au départ)
insert into app.accounts(id, role)
  select 'eleveGLD' || lpad(n::text, 2, '0'), 'eleve' from generate_series(1, 31) n
  on conflict do nothing;
insert into app.accounts(id, role) values ('enseignant', 'enseignant') on conflict do nothing;

-- Vérifie le jeton et renvoie l'identifiant du compte
create or replace function app.who(tok uuid, need text default null) returns text
language plpgsql security definer set search_path = app, pg_temp as $$
declare a text; r text;
begin
  select s.account_id, c.role into a, r from app.sessions s join app.accounts c on c.id = s.account_id
   where s.token = tok and s.expires_at > now();
  if a is null then raise exception 'session_invalide' using errcode = '28000'; end if;
  if need is not null and r <> need then raise exception 'acces_refuse' using errcode = '42501'; end if;
  return a;
end $$;

create or replace function public.needs_setup() returns boolean
language sql security definer set search_path = app, pg_temp as $$
  select pwd_hash is null from app.accounts where id = 'enseignant'
$$;

create or replace function public.teacher_setup(pwd text) returns jsonb
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare t uuid;
begin
  if length(coalesce(pwd, '')) < 8 then raise exception 'mot_de_passe_trop_court'; end if;
  update app.accounts set pwd_hash = crypt(pwd, gen_salt('bf'))
   where id = 'enseignant' and pwd_hash is null;
  if not found then raise exception 'deja_configure'; end if;
  insert into app.sessions(account_id, expires_at) values ('enseignant', now() + interval '30 days') returning token into t;
  return jsonb_build_object('token', t, 'id', 'enseignant', 'role', 'enseignant');
end $$;

create or replace function public.login(uid text, pwd text) returns jsonb
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare a app.accounts; t uuid;
begin
  select * into a from app.accounts where id = uid;
  if a.id is null or a.pwd_hash is null then
    perform pg_sleep(0.5);
    return jsonb_build_object('error', 'inconnu');
  end if;
  if a.locked_until is not null and a.locked_until > now() then
    return jsonb_build_object('error', 'bloque');
  end if;
  if a.pwd_hash <> crypt(pwd, a.pwd_hash) then
    update app.accounts set failed = case when failed >= 9 then 0 else failed + 1 end,
      locked_until = case when failed >= 9 then now() + interval '5 minutes' else locked_until end
     where id = a.id;
    perform pg_sleep(0.5);
    return jsonb_build_object('error', 'mot_de_passe');
  end if;
  update app.accounts set failed = 0, locked_until = null where id = a.id;
  delete from app.sessions where expires_at < now();
  insert into app.sessions(account_id, expires_at)
    values (a.id, now() + case when a.role = 'enseignant' then interval '30 days' else interval '12 hours' end)
    returning token into t;
  return jsonb_build_object('token', t, 'id', a.id, 'role', a.role);
end $$;

create or replace function public.logout(tok uuid) returns void
language sql security definer set search_path = app, pg_temp as $$
  delete from app.sessions where token = tok
$$;

create or replace function public.student_home(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); lv int;
begin
  select level into lv from app.accounts where id = me;
  return jsonb_build_object(
    'id', me, 'level', lv,
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 't', title, 'x', body, 'h', hints) order by created_at)
                   from app.dictations where level = lv), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'd', dictation_id, 'score', score, 'date', created_at) order by created_at)
                   from app.results where account_id = me), '[]'));
end $$;

create or replace function public.submit_result(tok uuid, did uuid, score int, err int, cats jsonb, miss text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve'); t text; rid uuid;
begin
  select title into t from app.dictations where id = did;
  if t is null then raise exception 'dictee_inconnue'; end if;
  insert into app.results(account_id, dictation_id, dictation_title, score, err, cats, miss)
    values (me, did, t, greatest(0, least(100, score)), greatest(0, err), coalesce(cats, '{}'), coalesce(miss[1:60], '{}'))
    returning id into rid;
  return rid;
end $$;

create or replace function public.save_exercise(tok uuid, rid uuid, cat text, ok int, total int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok, 'eleve');
begin
  if total not between 1 and 10 or ok not between 0 and total then raise exception 'valeurs_invalides'; end if;
  update app.results
     set ex = (select coalesce(jsonb_agg(e), '[]') from jsonb_array_elements(ex) e where e->>'cat' <> cat)
              || jsonb_build_array(jsonb_build_object('cat', left(cat, 20), 'ok', ok, 'total', total))
   where id = rid and account_id = me;
end $$;

create or replace function public.teacher_data(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return jsonb_build_object(
    'accounts', (select jsonb_agg(jsonb_build_object('id', id, 'level', level, 'pwd', pwd_hash is not null) order by id)
                 from app.accounts where role = 'eleve'),
    'dictations', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'lv', level, 't', title, 'x', body, 'h', hints) order by level, created_at)
                 from app.dictations), '[]'),
    'results', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'a', account_id, 'd', dictation_id, 't', dictation_title,
                 'date', created_at, 'score', score, 'err', err, 'cats', cats, 'miss', miss, 'ex', ex) order by created_at)
                 from app.results), '[]'));
end $$;

create or replace function public.set_level(tok uuid, uid text, lv int) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  update app.accounts set level = lv where id = uid and role = 'eleve';
end $$;

-- pwds : {"eleveGLD01": "mesange7", ...} ; une valeur vide est ignorée
create or replace function public.set_passwords(tok uuid, pwds jsonb) returns int
language plpgsql security definer set search_path = app, extensions, pg_temp as $$
declare k text; v text; n int := 0;
begin
  perform app.who(tok, 'enseignant');
  for k, v in select * from jsonb_each_text(pwds) loop
    v := btrim(v);
    if v = '' then continue; end if;
    if k = 'enseignant' and length(v) < 8 then raise exception 'mot_de_passe_trop_court'; end if;
    update app.accounts set pwd_hash = crypt(v, gen_salt('bf')), failed = 0, locked_until = null where id = k;
    if found then n := n + 1; delete from app.sessions where account_id = k and token <> tok; end if;
  end loop;
  return n;
end $$;

create or replace function public.add_dictation(tok uuid, lv int, title text, body text, hints text[]) returns uuid
language plpgsql security definer set search_path = app, pg_temp as $$
declare i uuid;
begin
  perform app.who(tok, 'enseignant');
  insert into app.dictations(level, title, body, hints) values (lv, btrim(title), btrim(body), coalesce(hints, '{}')) returning id into i;
  return i;
end $$;

create or replace function public.delete_dictation(tok uuid, did uuid) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  delete from app.dictations where id = did;
end $$;

-- Seules les fonctions ci-dessus sont appelables depuis le navigateur
revoke execute on all functions in schema app from public, anon, authenticated;
do $$ declare f text; begin
  foreach f in array array['needs_setup()','teacher_setup(text)','login(text,text)','logout(uuid)','student_home(uuid)',
    'submit_result(uuid,uuid,int,int,jsonb,text[])','save_exercise(uuid,uuid,text,int,int)','teacher_data(uuid)',
    'set_level(uuid,text,int)','set_passwords(uuid,jsonb)','add_dictation(uuid,int,text,text,text[])','delete_dictation(uuid,uuid)'] loop
    execute format('revoke execute on function public.%s from public, authenticated', f);
    execute format('grant execute on function public.%s to anon', f);
  end loop;
end $$;

-- Passage automatique de niveau (5 dictées sans faute) : voir supabase/passage_niveau.sql, puis remediation.sql, puis seconde_chance.sql, puis niveau0.sql, à exécuter dans cet ordre après ce fichier.
-- Dictées de départ : voir supabase/dictees.sql (68 dictées par niveau, niveaux 0 à 6)
