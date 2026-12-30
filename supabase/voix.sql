-- Dictées lues avec la voix de l'enseignant
-- Chaque dictée est enregistrée morceau par morceau (une phrase, ou un groupe nominal aux niveaux 0 et 1),
-- dans le même découpage que la lecture de l'application.
-- Un enregistrement n'est entendu par les élèves qu'une fois validé par l'enseignant ; sinon, la voix de synthèse lit la dictée.
-- À exécuter après tolerance_lexicale.sql.

create table if not exists app.recordings(
  dictation_id uuid primary key references app.dictations(id) on delete cascade,
  parts int not null check (parts between 1 and 30),
  validated boolean not null default false,
  updated_at timestamptz not null default now()
);
create table if not exists app.audio(
  dictation_id uuid not null references app.recordings(dictation_id) on delete cascade,
  part int not null check (part >= 0),
  mime text not null check (length(mime) <= 60),
  data bytea not null,
  primary key (dictation_id, part)
);
alter table app.recordings enable row level security;
alter table app.audio enable row level security;

-- Enregistre un morceau (l'enregistrement redevient « à valider »)
create or replace function public.save_audio(tok uuid, did uuid, part int, total int, mime text, b64 text) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if total not between 1 and 30 or part not between 0 and total - 1 or length(coalesce(b64, '')) not between 10 and 2000000
     or mime !~ '^audio/[a-z0-9.+-]+(;\s*codecs=[a-z0-9.,+-]+)?$' then
    raise exception 'valeurs_invalides';
  end if;
  if not exists (select 1 from app.dictations where id = did) then raise exception 'dictee_inconnue'; end if;
  insert into app.recordings(dictation_id, parts, validated, updated_at) values (did, total, false, now())
    on conflict on constraint recordings_pkey do update set parts = excluded.parts, validated = false, updated_at = now();
  delete from app.audio a where a.dictation_id = did and a.part >= total;
  insert into app.audio(dictation_id, part, mime, data) values (did, part, mime, decode(b64, 'base64'))
    on conflict on constraint audio_pkey do update set mime = excluded.mime, data = excluded.data;
end $$;

-- Récupère un enregistrement complet : l'enseignant les voit tous, un élève seulement ceux qui sont validés
create or replace function public.get_audio(tok uuid, did uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
declare me text := app.who(tok); r app.recordings;
begin
  select * into r from app.recordings where dictation_id = did;
  if r.dictation_id is null then return null; end if;
  if not r.validated and (select role from app.accounts where id = me) <> 'enseignant' then return null; end if;
  if (select count(*) from app.audio where dictation_id = did) <> r.parts then return null; end if;
  return jsonb_build_object('validated', r.validated, 'parts',
    (select jsonb_agg(jsonb_build_object('m', mime, 'b', encode(data, 'base64')) order by part) from app.audio where dictation_id = did));
end $$;

-- État des enregistrements, pour le tableau de bord de l'enseignant
create or replace function public.audio_list(tok uuid) returns jsonb
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  return coalesce((select jsonb_object_agg(r.dictation_id, jsonb_build_object('parts', r.parts, 'ok', r.validated,
            'complet', (select count(*) from app.audio a where a.dictation_id = r.dictation_id) = r.parts))
    from app.recordings r), '{}');
end $$;

-- Valider (ok = true) ou supprimer (ok = false) l'enregistrement d'une dictée
create or replace function public.set_audio_status(tok uuid, did uuid, ok boolean) returns void
language plpgsql security definer set search_path = app, pg_temp as $$
begin
  perform app.who(tok, 'enseignant');
  if ok then
    if (select count(*) from app.audio where dictation_id = did) <> coalesce((select parts from app.recordings where dictation_id = did), -1) then
      raise exception 'enregistrement_incomplet';
    end if;
    update app.recordings set validated = true, updated_at = now() where dictation_id = did;
  else
    delete from app.recordings where dictation_id = did;
  end if;
end $$;

revoke execute on function public.save_audio(uuid, uuid, int, int, text, text) from public, authenticated;
revoke execute on function public.get_audio(uuid, uuid) from public, authenticated;
revoke execute on function public.audio_list(uuid) from public, authenticated;
revoke execute on function public.set_audio_status(uuid, uuid, boolean) from public, authenticated;
grant execute on function public.save_audio(uuid, uuid, int, int, text, text) to anon;
grant execute on function public.get_audio(uuid, uuid) to anon;
grant execute on function public.audio_list(uuid) to anon;
grant execute on function public.set_audio_status(uuid, uuid, boolean) to anon;
