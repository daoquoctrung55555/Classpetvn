-- ClassPet VN: bài nộp nhiệm vụ
-- Chạy toàn bộ script trong Supabase SQL Editor một lần.
create table if not exists public.task_submissions (
  id uuid primary key default gen_random_uuid(),
  class_id uuid not null references public.classes(id) on delete cascade,
  task_id uuid not null references public.tasks(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  pet_id uuid not null references public.pets(id) on delete cascade,
  answer_text text not null default '',
  file_path text,
  file_name text,
  file_mime text,
  status text not null default 'submitted' check (status in ('submitted','reviewed')),
  submitted_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(task_id, pet_id)
);

alter table public.task_submissions enable row level security;
drop policy if exists "Teachers read submissions in own classes" on public.task_submissions;
create policy "Teachers read submissions in own classes"
on public.task_submissions for select to authenticated
using (exists (
  select 1 from public.classes c
  where c.id = task_submissions.class_id and c.teacher_id = auth.uid()
));

drop policy if exists "Teachers update submissions in own classes" on public.task_submissions;
create policy "Teachers update submissions in own classes"
on public.task_submissions for update to authenticated
using (exists (
  select 1 from public.classes c
  where c.id = task_submissions.class_id and c.teacher_id = auth.uid()
))
with check (exists (
  select 1 from public.classes c
  where c.id = task_submissions.class_id and c.teacher_id = auth.uid()
));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('classpet-task-submissions','classpet-task-submissions',false,52428800,
  array['image/jpeg','image/png','image/webp','application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.ms-powerpoint','application/vnd.openxmlformats-officedocument.presentationml.presentation','application/vnd.ms-excel','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','text/plain'])
on conflict (id) do update set public=false, file_size_limit=52428800, allowed_mime_types=excluded.allowed_mime_types;

-- Storage policies must not query tables protected by RLS as anon.
-- This SECURITY DEFINER validator checks the class/task/pet relationship safely.
create or replace function public.classpet_validate_submission_object(
  p_object_name text,
  p_require_submission boolean default false
) returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_parts text[];
  v_class_id uuid;
  v_task_id uuid;
  v_pet_id uuid;
  v_valid boolean;
begin
  v_parts := string_to_array(coalesce(p_object_name,''),'/');
  if array_length(v_parts,1) < 4
     or v_parts[1] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     or v_parts[2] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     or v_parts[3] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  then return false; end if;

  v_class_id := v_parts[1]::uuid;
  v_task_id := v_parts[2]::uuid;
  v_pet_id := v_parts[3]::uuid;

  select exists (
    select 1
    from public.tasks t
    join public.pets p on p.id = v_pet_id
    join public.students st on st.id = p.student_id
    where t.id = v_task_id
      and t.class_id = v_class_id
      and st.class_id = v_class_id
  ) into v_valid;

  if not v_valid then return false; end if;

  if p_require_submission then
    return exists (
      select 1 from public.task_submissions sub
      where sub.file_path = p_object_name
        and sub.class_id = v_class_id
        and sub.task_id = v_task_id
        and sub.pet_id = v_pet_id
    );
  end if;

  return true;
end;
$$;

revoke all on function public.classpet_validate_submission_object(text,boolean) from public;
grant execute on function public.classpet_validate_submission_object(text,boolean) to anon, authenticated;

drop policy if exists "ClassPet student upload task files" on storage.objects;
create policy "ClassPet student upload task files"
on storage.objects for insert to anon, authenticated
with check (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,false)
);

drop policy if exists "ClassPet students read submitted task files" on storage.objects;
create policy "ClassPet students read submitted task files"
on storage.objects for select to anon, authenticated
using (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,true)
);

drop policy if exists "Teachers read own class task files" on storage.objects;
create policy "Teachers read own class task files"
on storage.objects for select to authenticated
using (
  bucket_id = 'classpet-task-submissions'
  and exists (
    select 1 from public.classes c
    where c.id = (string_to_array(storage.objects.name,'/'))[1]::uuid
      and c.teacher_id = auth.uid()
  )
);

create or replace function public.student_submit_task(
  p_class_code text,
  p_student_name text,
  p_pet_name text,
  p_task_id uuid,
  p_answer_text text default '',
  p_file_path text default null,
  p_file_name text default null,
  p_file_mime text default null
) returns jsonb
language plpgsql security definer set search_path = public
as $$
declare v_login jsonb; v_task public.tasks%rowtype; v_pet_id uuid; v_student_id uuid; v_class_id uuid;
begin
  v_login := public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);
  if coalesce((v_login->>'success')::boolean,false) is not true then
    return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));
  end if;
  v_class_id := (v_login->>'class_id')::uuid;
  v_student_id := (v_login->>'student_id')::uuid;
  v_pet_id := (v_login->>'pet_id')::uuid;
  select * into v_task from public.tasks where id=p_task_id and class_id=v_class_id;
  if not found then return jsonb_build_object('success',false,'message','Nhiệm vụ không thuộc lớp của em.'); end if;
  if length(trim(coalesce(p_answer_text,'')))=0 and p_file_path is null then
    return jsonb_build_object('success',false,'message','Hãy viết câu trả lời hoặc đính kèm tệp trước khi nộp.');
  end if;
  if p_file_path is not null and p_file_path not like v_class_id::text||'/'||p_task_id::text||'/'||v_pet_id::text||'/%' then
    return jsonb_build_object('success',false,'message','Đường dẫn tệp không hợp lệ.');
  end if;
  insert into public.task_submissions(class_id,task_id,student_id,pet_id,answer_text,file_path,file_name,file_mime,status,submitted_at,updated_at)
  values(v_class_id,p_task_id,v_student_id,v_pet_id,coalesce(p_answer_text,''),p_file_path,p_file_name,p_file_mime,'submitted',now(),now())
  on conflict(task_id,pet_id) do update set answer_text=excluded.answer_text,file_path=excluded.file_path,file_name=excluded.file_name,file_mime=excluded.file_mime,status='submitted',submitted_at=now(),updated_at=now();
  return jsonb_build_object('success',true,'message','Đã nộp bài thành công.');
end $$;

create or replace function public.student_get_task_submissions(
  p_class_code text,p_student_name text,p_pet_name text
) returns jsonb
language plpgsql security definer set search_path = public
as $$
declare v_login jsonb; v_pet_id uuid; v_class_id uuid; v_rows jsonb;
begin
  v_login := public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);
  if coalesce((v_login->>'success')::boolean,false) is not true then
    return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));
  end if;
  v_pet_id := (v_login->>'pet_id')::uuid; v_class_id := (v_login->>'class_id')::uuid;
  select coalesce(jsonb_agg(jsonb_build_object('task_id',task_id,'answer_text',answer_text,'file_path',file_path,'file_name',file_name,'file_mime',file_mime,'status',status,'submitted_at',submitted_at) order by submitted_at desc),'[]'::jsonb)
  into v_rows from public.task_submissions where pet_id=v_pet_id and class_id=v_class_id;
  return jsonb_build_object('success',true,'submissions',v_rows);
end $$;

revoke all on function public.student_submit_task(text,text,text,uuid,text,text,text,text) from public;
grant execute on function public.student_submit_task(text,text,text,uuid,text,text,text,text) to anon, authenticated;
revoke all on function public.student_get_task_submissions(text,text,text) from public;
grant execute on function public.student_get_task_submissions(text,text,text) to anon, authenticated;


-- Refresh PostgREST RPC schema cache after creating submission functions.
notify pgrst, 'reload schema';


-- Allow a student to remove the current uploaded file before deleting its
-- submission row. The validator only permits paths that belong to an existing
-- submission in this bucket.
drop policy if exists "ClassPet student delete own submitted task files" on storage.objects;
create policy "ClassPet student delete own submitted task files"
on storage.objects for delete to anon, authenticated
using (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,true)
);

-- Student-authorized removal of the submission record.
create or replace function public.student_delete_task_submission(
  p_class_code text,
  p_student_name text,
  p_pet_name text,
  p_task_id uuid
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_login jsonb;
  v_class_id uuid;
  v_student_id uuid;
  v_pet_id uuid;
begin
  v_login := public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);
  if coalesce((v_login->>'success')::boolean,false) is not true then
    return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));
  end if;

  v_class_id := (v_login->>'class_id')::uuid;
  v_student_id := (v_login->>'student_id')::uuid;
  v_pet_id := (v_login->>'pet_id')::uuid;

  delete from public.task_submissions
  where class_id = v_class_id
    and task_id = p_task_id
    and student_id = v_student_id
    and pet_id = v_pet_id;

  if not found then
    return jsonb_build_object('success',false,'message','Không tìm thấy bài nộp để xoá.');
  end if;

  return jsonb_build_object('success',true,'message','Đã xoá bài nộp.');
end;
$$;

revoke all on function public.student_delete_task_submission(text,text,text,uuid) from public;
grant execute on function public.student_delete_task_submission(text,text,text,uuid) to anon, authenticated;

notify pgrst, 'reload schema';


-- Teacher-side secure access: use SECURITY DEFINER RPCs so the teacher UI
-- does not depend on direct SELECT/UPDATE grants for task_submissions.
create or replace function public.teacher_get_class_task_submissions(
  p_class_id uuid
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_rows jsonb;
begin
  if auth.uid() is null or not exists (
    select 1 from public.classes c
    where c.id = p_class_id and c.teacher_id = auth.uid()
  ) then
    return jsonb_build_object('success',false,'message','Bạn không có quyền xem bài nộp của lớp này.');
  end if;

  select coalesce(
    jsonb_agg(to_jsonb(sub) order by sub.submitted_at desc),
    '[]'::jsonb
  )
  into v_rows
  from public.task_submissions sub
  where sub.class_id = p_class_id;

  return jsonb_build_object('success',true,'submissions',v_rows);
end;
$$;

-- Recreate this RPC so PostgREST refreshes the exact argument names used by the UI.
drop function if exists public.teacher_view_task_submission(uuid,uuid);

create function public.teacher_view_task_submission(
  p_task_id uuid,
  p_pet_id uuid
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_sub public.task_submissions%rowtype;
begin
  if auth.uid() is null then
    return jsonb_build_object('success',false,'message','Vui lòng đăng nhập giáo viên.');
  end if;

  select sub.* into v_sub
  from public.task_submissions sub
  join public.classes c on c.id = sub.class_id
  where sub.task_id = p_task_id
    and sub.pet_id = p_pet_id
    and c.teacher_id = auth.uid()
  limit 1;

  if not found then
    return jsonb_build_object('success',false,'message','Không tìm thấy bài nộp hoặc bạn không có quyền xem.');
  end if;

  update public.task_submissions
  set status = 'reviewed', updated_at = now()
  where id = v_sub.id
  returning * into v_sub;

  return jsonb_build_object('success',true,'submission',to_jsonb(v_sub));
end;
$$;

revoke all on function public.teacher_get_class_task_submissions(uuid) from public;
grant execute on function public.teacher_get_class_task_submissions(uuid) to authenticated;
revoke all on function public.teacher_view_task_submission(uuid,uuid) from public;
grant execute on function public.teacher_view_task_submission(uuid,uuid) to authenticated;

notify pgrst, 'reload schema';


-- ClassPet: bổ sung nhiều tệp, nộp bổ sung không ghi đè/xóa, khóa nộp khi quá hạn.
create table if not exists public.task_submission_files (
 id uuid primary key default gen_random_uuid(),
 submission_id uuid not null references public.task_submissions(id) on delete cascade,
 class_id uuid not null references public.classes(id) on delete cascade,
 task_id uuid not null references public.tasks(id) on delete cascade,
 pet_id uuid not null references public.pets(id) on delete cascade,
 file_path text not null unique,
 file_name text not null,
 file_mime text,
 submitted_at timestamptz not null default now()
);
alter table public.task_submission_files enable row level security;
drop policy if exists "Teachers read own class submission files metadata" on public.task_submission_files;
create policy "Teachers read own class submission files metadata" on public.task_submission_files for select to authenticated
using (exists(select 1 from public.classes c where c.id=task_submission_files.class_id and c.teacher_id=auth.uid()));

create or replace function public.classpet_validate_submission_object(p_object_name text,p_require_submission boolean default false)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_parts text[]; v_class_id uuid; v_task_id uuid; v_pet_id uuid; v_valid boolean;
begin
 v_parts:=string_to_array(coalesce(p_object_name,''),'/');
 if array_length(v_parts,1)<4 or v_parts[1]!~*'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' or v_parts[2]!~*'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' or v_parts[3]!~*'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then return false; end if;
 v_class_id:=v_parts[1]::uuid;v_task_id:=v_parts[2]::uuid;v_pet_id:=v_parts[3]::uuid;
 select exists(select 1 from public.tasks t join public.pets p on p.id=v_pet_id join public.students st on st.id=p.student_id where t.id=v_task_id and t.class_id=v_class_id and st.class_id=v_class_id) into v_valid;
 if not v_valid then return false; end if;
 if not p_require_submission and exists(select 1 from public.tasks t where t.id=v_task_id and t.due_date is not null and (now() at time zone 'Asia/Ho_Chi_Minh')::date>t.due_date) then return false; end if;
 if p_require_submission then return exists(select 1 from public.task_submissions sub where sub.file_path=p_object_name and sub.class_id=v_class_id and sub.task_id=v_task_id and sub.pet_id=v_pet_id) or exists(select 1 from public.task_submission_files sf where sf.file_path=p_object_name and sf.class_id=v_class_id and sf.task_id=v_task_id and sf.pet_id=v_pet_id); end if;
 return true;
end $$;
revoke all on function public.classpet_validate_submission_object(text,boolean) from public;
grant execute on function public.classpet_validate_submission_object(text,boolean) to anon,authenticated;

create or replace function public.student_append_task_submission(
 p_class_code text,p_student_name text,p_pet_name text,p_task_id uuid,p_answer_text text default '',p_files jsonb default '[]'::jsonb
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_login jsonb;v_task public.tasks%rowtype;v_class_id uuid;v_student_id uuid;v_pet_id uuid;v_sub public.task_submissions%rowtype;v_file jsonb;v_path text;v_name text;v_mime text;v_added integer:=0;
begin
 v_login:=public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);
 if coalesce((v_login->>'success')::boolean,false) is not true then return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));end if;
 v_class_id:=(v_login->>'class_id')::uuid;v_student_id:=(v_login->>'student_id')::uuid;v_pet_id:=(v_login->>'pet_id')::uuid;
 select * into v_task from public.tasks where id=p_task_id and class_id=v_class_id;
 if not found then return jsonb_build_object('success',false,'message','Nhiệm vụ không thuộc lớp của em.');end if;
 if v_task.due_date is not null and (now() at time zone 'Asia/Ho_Chi_Minh')::date>v_task.due_date then return jsonb_build_object('success',false,'message','Đã quá hạn nộp bài. Em không thể nộp bổ sung nữa.');end if;
 if length(trim(coalesce(p_answer_text,'')))=0 and (p_files is null or jsonb_array_length(p_files)=0) then return jsonb_build_object('success',false,'message','Hãy nhập nội dung bổ sung hoặc chọn ít nhất một tệp.');end if;
 insert into public.task_submissions(class_id,task_id,student_id,pet_id,answer_text,status,submitted_at,updated_at)
 values(v_class_id,p_task_id,v_student_id,v_pet_id,coalesce(nullif(trim(p_answer_text),''),''),'submitted',now(),now())
 on conflict(task_id,pet_id) do update set answer_text=case when trim(coalesce(excluded.answer_text,''))='' then task_submissions.answer_text when trim(coalesce(task_submissions.answer_text,''))='' then excluded.answer_text else task_submissions.answer_text||E'\n\n--- Bổ sung lúc '||to_char(now(),'DD/MM/YYYY HH24:MI')||' ---\n'||excluded.answer_text end,status='submitted',updated_at=now()
 returning * into v_sub;
 for v_file in select value from jsonb_array_elements(coalesce(p_files,'[]'::jsonb)) loop
  v_path:=v_file->>'file_path';v_name:=coalesce(v_file->>'file_name','Tệp đính kèm');v_mime:=v_file->>'file_mime';
  if v_path is null or v_path not like v_class_id::text||'/'||p_task_id::text||'/'||v_pet_id::text||'/%' then return jsonb_build_object('success',false,'message','Đường dẫn tệp không hợp lệ.');end if;
  insert into public.task_submission_files(submission_id,class_id,task_id,pet_id,file_path,file_name,file_mime) values(v_sub.id,v_class_id,p_task_id,v_pet_id,v_path,v_name,v_mime) on conflict(file_path) do nothing;
  v_added:=v_added+1;
 end loop;
 return jsonb_build_object('success',true,'message','Đã bổ sung bài nộp.','files_added',v_added);
end $$;
revoke all on function public.student_append_task_submission(text,text,text,uuid,text,jsonb) from public;
grant execute on function public.student_append_task_submission(text,text,text,uuid,text,jsonb) to anon,authenticated;

create or replace function public.student_get_task_submissions(p_class_code text,p_student_name text,p_pet_name text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_login jsonb;v_pet_id uuid;v_class_id uuid;v_rows jsonb;
begin
 v_login:=public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);if coalesce((v_login->>'success')::boolean,false) is not true then return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));end if;
 v_pet_id:=(v_login->>'pet_id')::uuid;v_class_id:=(v_login->>'class_id')::uuid;
 select coalesce(jsonb_agg(to_jsonb(sub)||jsonb_build_object('files',coalesce((select jsonb_agg(to_jsonb(sf) order by sf.submitted_at) from public.task_submission_files sf where sf.submission_id=sub.id),'[]'::jsonb)) order by sub.submitted_at desc),'[]'::jsonb) into v_rows from public.task_submissions sub where sub.pet_id=v_pet_id and sub.class_id=v_class_id;
 return jsonb_build_object('success',true,'submissions',v_rows);
end $$;
revoke all on function public.student_get_task_submissions(text,text,text) from public;grant execute on function public.student_get_task_submissions(text,text,text) to anon,authenticated;

create or replace function public.teacher_get_class_task_submissions(p_class_id uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_rows jsonb;
begin
 if auth.uid() is null or not exists(select 1 from public.classes c where c.id=p_class_id and c.teacher_id=auth.uid()) then return jsonb_build_object('success',false,'message','Bạn không có quyền xem bài nộp của lớp này.');end if;
 select coalesce(jsonb_agg(to_jsonb(sub)||jsonb_build_object('files',coalesce((select jsonb_agg(to_jsonb(sf) order by sf.submitted_at) from public.task_submission_files sf where sf.submission_id=sub.id),'[]'::jsonb)) order by sub.submitted_at desc),'[]'::jsonb) into v_rows from public.task_submissions sub where sub.class_id=p_class_id;
 return jsonb_build_object('success',true,'submissions',v_rows);
end $$;
revoke all on function public.teacher_get_class_task_submissions(uuid) from public;grant execute on function public.teacher_get_class_task_submissions(uuid) to authenticated;
notify pgrst,'reload schema';


-- Bài nộp không được học sinh tự xóa; chỉ được bổ sung thêm.
drop function if exists public.student_delete_task_submission(text,text,text,uuid);
drop policy if exists "ClassPet student delete own submitted task files" on storage.objects;
notify pgrst,'reload schema';


-- Keep legacy RPC safe: it now appends rather than replacing/deleting existing work.
create or replace function public.student_submit_task(
 p_class_code text,p_student_name text,p_pet_name text,p_task_id uuid,p_answer_text text default '',p_file_path text default null,p_file_name text default null,p_file_mime text default null
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_files jsonb:='[]'::jsonb;
begin
 if p_file_path is not null then v_files:=jsonb_build_array(jsonb_build_object('file_path',p_file_path,'file_name',coalesce(p_file_name,'Tệp đính kèm'),'file_mime',p_file_mime));end if;
 return public.student_append_task_submission(p_class_code,p_student_name,p_pet_name,p_task_id,coalesce(p_answer_text,''),v_files);
end $$;
revoke all on function public.student_submit_task(text,text,text,uuid,text,text,text,text) from public;
grant execute on function public.student_submit_task(text,text,text,uuid,text,text,text,text) to anon,authenticated;
notify pgrst,'reload schema';


-- Allow authenticated teachers to create tasks only in their own class.
alter table public.tasks enable row level security;
drop policy if exists "ClassPet teachers create tasks in own class" on public.tasks;
create policy "ClassPet teachers create tasks in own class"
on public.tasks for insert to authenticated
with check (
  exists (
    select 1 from public.classes c
    where c.id = tasks.class_id
      and c.teacher_id = auth.uid()
  )
);


-- Restore explicit student delete action. Submit/append never invokes this RPC.
drop policy if exists "ClassPet student delete own submitted task files" on storage.objects;
create policy "ClassPet student delete own submitted task files"
on storage.objects for delete to anon, authenticated
using (
  bucket_id = 'classpet-task-submissions'
  and public.classpet_validate_submission_object(storage.objects.name,true)
);

create or replace function public.student_delete_task_submission(
 p_class_code text,p_student_name text,p_pet_name text,p_task_id uuid
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_login jsonb;v_class_id uuid;v_student_id uuid;v_pet_id uuid;v_deleted uuid;
begin
 v_login:=public.student_login_by_class_code(p_class_code,p_student_name,p_pet_name);
 if coalesce((v_login->>'success')::boolean,false) is not true then
  return jsonb_build_object('success',false,'message',coalesce(v_login->>'message','Không xác thực được học sinh.'));
 end if;
 v_class_id:=(v_login->>'class_id')::uuid;v_student_id:=(v_login->>'student_id')::uuid;v_pet_id:=(v_login->>'pet_id')::uuid;
 delete from public.task_submissions
 where class_id=v_class_id and task_id=p_task_id and student_id=v_student_id and pet_id=v_pet_id
 returning id into v_deleted;
 if v_deleted is null then return jsonb_build_object('success',false,'message','Không tìm thấy bài nộp để xóa.');end if;
 return jsonb_build_object('success',true,'message','Đã xóa bài nộp.');
end $$;
revoke all on function public.student_delete_task_submission(text,text,text,uuid) from public;
grant execute on function public.student_delete_task_submission(text,text,text,uuid) to anon,authenticated;
notify pgrst,'reload schema';
