-- ══════════════════════════════════════
-- EXTENSIONES
-- ══════════════════════════════════════
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ══════════════════════════════════════
-- ENUM TYPES
-- ══════════════════════════════════════
CREATE TYPE user_role   AS ENUM ('superadmin', 'admin', 'user');
CREATE TYPE task_status AS ENUM ('open', 'pending', 'closed');
CREATE TYPE user_status AS ENUM ('active', 'inactive', 'suspended');

-- ══════════════════════════════════════
-- TABLA: profiles
-- Extiende auth.users de Supabase
-- ══════════════════════════════════════
CREATE TABLE profiles (
  id              UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  username        TEXT UNIQUE NOT NULL,
  full_name       TEXT NOT NULL,
  role            user_role NOT NULL DEFAULT 'user',
  status          user_status NOT NULL DEFAULT 'active',
  avatar_color    TEXT DEFAULT '#B5D4F4',     -- color del avatar de iniciales
  created_by      UUID REFERENCES profiles(id),
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ DEFAULT now(),
  updated_at      TIMESTAMPTZ DEFAULT now()
);

-- Trigger: actualizar updated_at automáticamente
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER profiles_updated_at
  BEFORE UPDATE ON profiles
  FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- ══════════════════════════════════════
-- TABLA: tasks
-- ══════════════════════════════════════
CREATE TABLE tasks (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  title           TEXT NOT NULL,
  description     TEXT,                       -- cifrado con pgcrypto en app layer
  status          task_status NOT NULL DEFAULT 'open',
  assigned_to     UUID NOT NULL REFERENCES profiles(id),
  created_by      UUID NOT NULL REFERENCES profiles(id),
  due_date        DATE,
  has_attachment  BOOLEAN DEFAULT false,
  created_at      TIMESTAMPTZ DEFAULT now(),
  updated_at      TIMESTAMPTZ DEFAULT now(),
  closed_at       TIMESTAMPTZ
);

CREATE TRIGGER tasks_updated_at
  BEFORE UPDATE ON tasks
  FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- Índices de rendimiento
CREATE INDEX idx_tasks_assigned_to ON tasks(assigned_to);
CREATE INDEX idx_tasks_status       ON tasks(status);
CREATE INDEX idx_tasks_created_by   ON tasks(created_by);

-- ══════════════════════════════════════
-- TABLA: attachments
-- ══════════════════════════════════════
CREATE TABLE attachments (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  task_id     UUID NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  file_name   TEXT NOT NULL,
  file_size   INTEGER,
  file_type   TEXT,
  storage_path TEXT NOT NULL,               -- path en Supabase Storage (privado)
  uploaded_by UUID NOT NULL REFERENCES profiles(id),
  created_at  TIMESTAMPTZ DEFAULT now()
);

-- ══════════════════════════════════════
-- TABLA: comments
-- ══════════════════════════════════════
CREATE TABLE comments (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  task_id     UUID NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  author_id   UUID NOT NULL REFERENCES profiles(id),
  body        TEXT NOT NULL,                -- cifrado en app layer
  created_at  TIMESTAMPTZ DEFAULT now()
);

-- ══════════════════════════════════════
-- TABLA: user_settings (configuración personal del usuario)
-- ══════════════════════════════════════
CREATE TABLE user_settings (
  user_id           UUID PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
  email_notif       BOOLEAN DEFAULT true,
  timezone          TEXT DEFAULT 'America/Panama',
  language          TEXT DEFAULT 'es',
  theme             TEXT DEFAULT 'light',   -- 'light' | 'dark'
  updated_at        TIMESTAMPTZ DEFAULT now()
);

-- ══════════════════════════════════════
-- TABLA: site_settings (solo superadmin)
-- ══════════════════════════════════════
CREATE TABLE site_settings (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,               -- cifrado para valores sensibles
  description TEXT,
  updated_by  UUID REFERENCES profiles(id),
  updated_at  TIMESTAMPTZ DEFAULT now()
);

-- Valores iniciales del sistema
INSERT INTO site_settings (key, value, description) VALUES
  ('app_name',            'TaskFlow Pro',   'Nombre del portal'),
  ('session_timeout_min', '60',             'Tiempo de sesión en minutos'),
  ('max_login_attempts',  '5',              'Intentos de login antes de bloqueo'),
  ('password_min_length', '12',             'Longitud mínima de contraseña'),
  ('require_2fa',         'false',          'Requerir 2FA (futura implementación)');

-- ══════════════════════════════════════
-- TABLA: audit_log
-- ══════════════════════════════════════
CREATE TABLE audit_log (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  event_type  TEXT NOT NULL,
  actor_id    UUID REFERENCES profiles(id),
  target_id   UUID,                        -- ID del recurso afectado
  target_type TEXT,                        -- 'task' | 'user' | 'settings'
  details     JSONB,                       -- datos adicionales del evento
  ip_address  INET,
  user_agent  TEXT,
  created_at  TIMESTAMPTZ DEFAULT now()
);

-- Función server-side para insertar en audit_log (SECURITY DEFINER)
CREATE OR REPLACE FUNCTION log_event(
  p_event_type  TEXT,
  p_actor_id    UUID,
  p_target_id   UUID DEFAULT NULL,
  p_target_type TEXT DEFAULT NULL,
  p_details     JSONB DEFAULT NULL,
  p_ip_address  INET DEFAULT NULL,
  p_user_agent  TEXT DEFAULT NULL
) RETURNS void AS $$
BEGIN
  INSERT INTO audit_log (event_type, actor_id, target_id, target_type, details, ip_address, user_agent)
  VALUES (p_event_type, p_actor_id, p_target_id, p_target_type, p_details, p_ip_address, p_user_agent);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Vista para SuperAdmin
CREATE VIEW v_audit_log AS
  SELECT
    al.*,
    p.full_name AS actor_name,
    p.username  AS actor_username,
    p.role      AS actor_role
  FROM audit_log al
  LEFT JOIN profiles p ON p.id = al.actor_id
  ORDER BY al.created_at DESC;

-- ══════════════════════════════════════
-- FUNCIÓN PARA LOGIN CON USUARIO
-- (Permite buscar el email asociado a un username antes de autenticar)
-- ══════════════════════════════════════
CREATE OR REPLACE FUNCTION get_email_by_username(p_username TEXT)
RETURNS TEXT AS $$
  SELECT u.email 
  FROM auth.users u
  JOIN public.profiles p ON p.id = u.id
  WHERE p.username = p_username;
$$ LANGUAGE sql SECURITY DEFINER;

-- ══════════════════════════════════════
-- CIFRADO AES-256 PARA SUPABASE (pgcrypto)
-- La clave se lee de un setting de PostgreSQL para que nunca aparezca
-- en pg_stat_activity ni en query logs.
-- Configurar con: ALTER DATABASE postgres SET app.encryption_key = 'clave';
-- ══════════════════════════════════════
CREATE OR REPLACE FUNCTION encrypt_field(plain_text TEXT)
RETURNS TEXT AS $$
  SELECT encode(
    pgp_sym_encrypt(plain_text, current_setting('app.encryption_key'), 'cipher-algo=aes256'),
    'base64'
  );
$$ LANGUAGE sql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION decrypt_field(encrypted_text TEXT)
RETURNS TEXT AS $$
  SELECT pgp_sym_decrypt(
    decode(encrypted_text, 'base64'),
    current_setting('app.encryption_key')
  )::TEXT;
$$ LANGUAGE sql SECURITY DEFINER;

-- ══════════════════════════════════════
-- RLS (Row Level Security) POLICIES
-- ══════════════════════════════════════

-- TABLA: tasks
ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
CREATE POLICY "superadmin_full_access" ON tasks USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'superadmin');
CREATE POLICY "admin_full_access" ON tasks USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
CREATE POLICY "user_own_tasks" ON tasks FOR SELECT USING (assigned_to = auth.uid());
CREATE POLICY "user_update_own_tasks" ON tasks FOR UPDATE USING (assigned_to = auth.uid()) WITH CHECK (assigned_to = auth.uid());
CREATE POLICY "admin_insert_tasks" ON tasks FOR INSERT WITH CHECK ((auth.jwt() -> 'app_metadata' ->> 'role') IN ('admin', 'superadmin'));
CREATE POLICY "admin_delete_tasks" ON tasks FOR DELETE USING ((auth.jwt() -> 'app_metadata' ->> 'role') IN ('admin', 'superadmin'));

-- TABLA: profiles
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "user_own_profile" ON profiles FOR SELECT USING (id = auth.uid());
CREATE POLICY "admin_view_all_profiles" ON profiles FOR SELECT USING ((auth.jwt() -> 'app_metadata' ->> 'role') IN ('admin', 'superadmin'));
CREATE POLICY "superadmin_manage_profiles" ON profiles FOR ALL USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'superadmin');

-- TABLA: site_settings
ALTER TABLE site_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY "superadmin_only_settings" ON site_settings FOR ALL USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'superadmin');

-- TABLA: audit_log
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
CREATE POLICY "superadmin_read_audit" ON audit_log FOR SELECT USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'superadmin');
CREATE POLICY "system_insert_audit" ON audit_log FOR INSERT WITH CHECK (false);

-- TABLA: attachments
ALTER TABLE attachments ENABLE ROW LEVEL SECURITY;
CREATE POLICY "task_members_view_attachments" ON attachments
  FOR SELECT USING (
    (auth.jwt() -> 'app_metadata' ->> 'role') IN ('admin', 'superadmin')
    OR EXISTS (SELECT 1 FROM tasks WHERE id = attachments.task_id AND assigned_to = auth.uid())
  );

-- TABLA: comments
ALTER TABLE comments ENABLE ROW LEVEL SECURITY;
CREATE POLICY "task_members_comments" ON comments
  FOR SELECT USING (
    (auth.jwt() -> 'app_metadata' ->> 'role') IN ('admin', 'superadmin')
    OR EXISTS (SELECT 1 FROM tasks WHERE id = comments.task_id AND assigned_to = auth.uid())
  );
CREATE POLICY "insert_comments" ON comments FOR INSERT WITH CHECK (author_id = auth.uid());
CREATE POLICY "superadmin_full_access_comments" ON comments USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'superadmin');
CREATE POLICY "admin_full_access_comments" ON comments USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- ══════════════════════════════════════
-- SINCRONIZACIÓN DE ROL A app_metadata
-- Mantiene auth.users.raw_app_meta_data en sync con profiles.role
-- para que las políticas RLS y el JWT tengan el rol correcto.
-- ══════════════════════════════════════
CREATE OR REPLACE FUNCTION sync_role_to_app_metadata()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE auth.users
  SET raw_app_meta_data =
    COALESCE(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', NEW.role)
  WHERE id = NEW.id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE TRIGGER profiles_sync_role_on_insert
  AFTER INSERT ON profiles
  FOR EACH ROW
  EXECUTE FUNCTION sync_role_to_app_metadata();

CREATE TRIGGER profiles_sync_role_on_update
  AFTER UPDATE OF role ON profiles
  FOR EACH ROW
  WHEN (OLD.role IS DISTINCT FROM NEW.role)
  EXECUTE FUNCTION sync_role_to_app_metadata();

-- ══════════════════════════════════════
-- RATE LIMITING DE LOGIN
-- ══════════════════════════════════════
CREATE TABLE login_attempts (
  id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  ip_address INET NOT NULL,
  username   TEXT,
  success    BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_login_attempts_ip_time ON login_attempts(ip_address, created_at);

ALTER TABLE login_attempts ENABLE ROW LEVEL SECURITY;
-- Nadie puede acceder directamente; solo las funciones SECURITY DEFINER
CREATE POLICY "no_direct_access" ON login_attempts USING (false);

-- Devuelve TRUE si el IP aún no superó el límite de intentos fallidos
CREATE OR REPLACE FUNCTION check_rate_limit(
  p_ip             INET,
  p_window_minutes INT DEFAULT 15,
  p_max_attempts   INT DEFAULT 5
) RETURNS BOOLEAN AS $$
  SELECT COUNT(*) < p_max_attempts
  FROM login_attempts
  WHERE ip_address = p_ip
    AND success    = false
    AND created_at > now() - (p_window_minutes || ' minutes')::interval;
$$ LANGUAGE sql SECURITY DEFINER;

-- Registra un intento de login (exitoso o fallido)
CREATE OR REPLACE FUNCTION record_login_attempt(
  p_ip       INET,
  p_username TEXT,
  p_success  BOOLEAN
) RETURNS void AS $$
  INSERT INTO login_attempts (ip_address, username, success)
  VALUES (p_ip, p_username, p_success);
$$ LANGUAGE sql SECURITY DEFINER;
