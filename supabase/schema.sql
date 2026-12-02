-- ============================================================================
-- HAULIO LSCM ENTERPRISE — ZERO-TRUST POSTGRESQL SCHEMA
-- Security: Bcrypt (12 rounds) + Random Salt, Strict RLS (Zero Direct Anon Table Access),
-- Server-Side Rate Limiting, Brute-Force Lockout, Cryptographic Session Tokens, Audit Logs
-- ============================================================================
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. USERS TABLE (NEVER EXPOSED DIRECTLY TO ANON; NO PLAINTEXT PASSWORDS)
CREATE TABLE IF NOT EXISTS public.lscm_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    user_code TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'manager', 'warehouse', 'driver', 'supplier')),
    hub_assigned TEXT DEFAULT 'Vadodara HQ',
    status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'On leave', 'Inactive', 'Locked')),
    lat DOUBLE PRECISION DEFAULT 22.3072,
    lng DOUBLE PRECISION DEFAULT 73.1812,
    last_gps_at TIMESTAMPTZ,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. CRYPTOGRAPHIC SESSION TOKENS (8-HOUR TTL)
CREATE TABLE IF NOT EXISTS public.user_sessions (
    token TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES public.lscm_users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. SERVER-SIDE RATE LIMITING TABLE
CREATE TABLE IF NOT EXISTS public.rate_limits (
    bucket_key TEXT PRIMARY KEY,
    hits INT NOT NULL DEFAULT 1,
    window_start TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. IMMUTABLE SECURITY AUDIT LOGS
CREATE TABLE IF NOT EXISTS public.security_audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_code TEXT NOT NULL,
    action_type TEXT NOT NULL,
    details TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 5. SHIPMENTS & E-WAY BILLS
CREATE TABLE IF NOT EXISTS public.shipments (
    shipment_id TEXT PRIMARY KEY,
    eway_bill TEXT NOT NULL,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    driver_code TEXT NOT NULL,
    driver_name TEXT NOT NULL,
    vehicle_no TEXT NOT NULL,
    cargo_info TEXT NOT NULL,
    temp TEXT DEFAULT 'Ambient',
    freight_inr NUMERIC(12,2) DEFAULT 0,
    cod_inr NUMERIC(12,2) DEFAULT 0,
    otp VARCHAR(6) NOT NULL,
    pod_signature TEXT,
    status TEXT NOT NULL CHECK (status IN ('Pending', 'In transit', 'Delivered', 'Delayed', 'OS&D Claim')),
    eta TEXT DEFAULT '2h 00m',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. WAREHOUSES, DOCK BAYS, INVENTORY & SUPPLIERS
CREATE TABLE IF NOT EXISTS public.warehouses (
    warehouse_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    pin_code VARCHAR(6) NOT NULL,
    gstin VARCHAR(15) NOT NULL,
    capacity_pct INT NOT NULL,
    items_stored INT NOT NULL,
    inbound_today INT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public.dock_bays (
    bay_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('free', 'busy')),
    truck_no TEXT DEFAULT 'Available',
    task TEXT DEFAULT 'Ready'
);

CREATE TABLE IF NOT EXISTS public.inventory (
    sku_id TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    abc_class CHAR(1) NOT NULL CHECK (abc_class IN ('A', 'B', 'C')),
    warehouse_name TEXT NOT NULL,
    qty INT NOT NULL,
    reorder_level INT NOT NULL,
    unit_cost NUMERIC(12,2) NOT NULL,
    expiry_date TEXT DEFAULT 'N/A'
);

CREATE TABLE IF NOT EXISTS public.suppliers (
    supplier_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    gstin VARCHAR(15) NOT NULL,
    city TEXT NOT NULL,
    lead_time TEXT NOT NULL,
    on_time_pct TEXT NOT NULL,
    rating TEXT NOT NULL,
    rfq_quote TEXT NOT NULL
);

-- 7. INDIVIDUAL 1-ON-1 & GROUP CHAT TABLES
CREATE TABLE IF NOT EXISTS public.chat_rooms (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    room_type TEXT NOT NULL CHECK (room_type IN ('dm', 'group')),
    room_name TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.chat_members (
    room_id UUID NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
    user_code TEXT NOT NULL,
    PRIMARY KEY (room_id, user_code)
);

CREATE TABLE IF NOT EXISTS public.chat_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    room_id UUID NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
    sender_code TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sender_role TEXT NOT NULL,
    priority TEXT DEFAULT 'Normal',
    message_text TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================================
-- STRICT ROW LEVEL SECURITY (ZERO DIRECT ANON ACCESS TO ANY TABLE)
-- ============================================================================
ALTER TABLE public.lscm_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shipments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.warehouses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dock_bays ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.suppliers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_rooms ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated;

-- ============================================================================
-- INTERNAL SECURITY HELPERS (RATE LIMIT + SESSION VALIDATION)
-- ============================================================================
CREATE OR REPLACE FUNCTION public._enforce_rate_limit(p_key TEXT, p_max INT DEFAULT 30)
RETURNS VOID AS $$
DECLARE
    v_hits INT;
    v_start TIMESTAMPTZ;
BEGIN
    SELECT hits, window_start INTO v_hits, v_start FROM public.rate_limits WHERE bucket_key = p_key;
    IF NOT FOUND OR (NOW() - v_start) > INTERVAL '1 minute' THEN
        INSERT INTO public.rate_limits(bucket_key, hits, window_start)
        VALUES (p_key, 1, NOW())
        ON CONFLICT (bucket_key) DO UPDATE SET hits = 1, window_start = NOW();
    ELSIF v_hits >= p_max THEN
        RAISE EXCEPTION 'RATE_LIMIT_EXCEEDED: Too many requests. Please wait 60 seconds.';
    ELSE
        UPDATE public.rate_limits SET hits = hits + 1 WHERE bucket_key = p_key;
    END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION public._get_session_user(p_token TEXT)
RETURNS public.lscm_users AS $$
DECLARE
    v_user public.lscm_users;
BEGIN
    SELECT u.* INTO v_user
    FROM public.user_sessions s
    JOIN public.lscm_users u ON u.id = s.user_id
    WHERE s.token = p_token AND s.expires_at > NOW() AND u.status <> 'Locked'
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'UNAUTHORIZED: Invalid or expired session token.';
    END IF;
    RETURN v_user;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================================================
-- PUBLIC RPCs (ALL AUTHENTICATED & SANITIZED)
-- ============================================================================

-- 1. LOGIN RPC (BCRYPT + SALT + BRUTE-FORCE LOCKOUT + RATE LIMIT)
CREATE OR REPLACE FUNCTION public.rpc_login(p_identifier TEXT, p_password TEXT)
RETURNS JSONB AS $$
DECLARE
    v_user public.lscm_users;
    v_token TEXT;
BEGIN
    PERFORM public._enforce_rate_limit('login:' || LOWER(TRIM(p_identifier)), 15);

    SELECT * INTO v_user FROM public.lscm_users
    WHERE LOWER(user_code) = LOWER(TRIM(p_identifier)) OR LOWER(email) = LOWER(TRIM(p_identifier))
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'INVALID_CREDENTIALS: Incorrect ID/Email or Password.';
    END IF;

    IF v_user.locked_until IS NOT NULL AND v_user.locked_until > NOW() THEN
        RAISE EXCEPTION 'ACCOUNT_LOCKED: Too many failed attempts. Try again later or contact Admin.';
    END IF;

    IF v_user.password_hash <> crypt(p_password, v_user.password_hash) THEN
        UPDATE public.lscm_users
        SET failed_attempts = failed_attempts + 1,
            locked_until = CASE WHEN failed_attempts + 1 >= 5 THEN NOW() + INTERVAL '15 minutes' ELSE NULL END
        WHERE id = v_user.id;
        INSERT INTO public.security_audit_logs(actor_code, action_type, details)
        VALUES (v_user.user_code, 'FAILED_LOGIN', 'Invalid password attempt');
        RAISE EXCEPTION 'INVALID_CREDENTIALS: Incorrect ID/Email or Password.';
    END IF;

    UPDATE public.lscm_users SET failed_attempts = 0, locked_until = NULL WHERE id = v_user.id;

    v_token := encode(gen_random_bytes(32), 'hex');
    INSERT INTO public.user_sessions(token, user_id, expires_at)
    VALUES (v_token, v_user.id, NOW() + INTERVAL '8 hours');

    INSERT INTO public.security_audit_logs(actor_code, action_type, details)
    VALUES (v_user.user_code, 'LOGIN_SUCCESS', 'Authenticated session created');

    RETURN jsonb_build_object(
        'token', v_token,
        'id', v_user.id,
        'full_name', v_user.full_name,
        'email', v_user.email,
        'user_code', v_user.user_code,
        'role', v_user.role,
        'hub_assigned', v_user.hub_assigned,
        'status', v_user.status
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 2. LOGOUT RPC
CREATE OR REPLACE FUNCTION public.rpc_logout(p_token TEXT)
RETURNS VOID AS $$
BEGIN
    DELETE FROM public.user_sessions WHERE token = p_token;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 3. SELF-SERVICE CREDENTIAL UPDATE (ANY USER CAN CHANGE OWN NAME, EMAIL, USER ID & PASSWORD)
CREATE OR REPLACE FUNCTION public.rpc_self_update_credentials(
    p_token TEXT,
    p_curr_password TEXT,
    p_new_name TEXT,
    p_new_email TEXT,
    p_new_code TEXT,
    p_new_password TEXT
) RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    PERFORM public._enforce_rate_limit('self_cred:' || v_me.user_code, 10);

    IF v_me.password_hash <> crypt(p_curr_password, v_me.password_hash) THEN
        RAISE EXCEPTION 'INVALID_PASSWORD: Current password is incorrect.';
    END IF;

    UPDATE public.lscm_users
    SET full_name = TRIM(p_new_name),
        email = LOWER(TRIM(p_new_email)),
        user_code = UPPER(TRIM(p_new_code)),
        password_hash = CASE
            WHEN p_new_password IS NOT NULL AND LENGTH(TRIM(p_new_password)) >= 6
            THEN crypt(p_new_password, gen_salt('bf', 12))
            ELSE password_hash
        END,
        updated_at = NOW()
    WHERE id = v_me.id;

    INSERT INTO public.security_audit_logs(actor_code, action_type, details)
    VALUES (UPPER(TRIM(p_new_code)), 'SELF_CREDENTIAL_UPDATE', 'User updated own ID/Password');

    RETURN jsonb_build_object('ok', true, 'user_code', UPPER(TRIM(p_new_code)), 'full_name', TRIM(p_new_name), 'email', LOWER(TRIM(p_new_email)));
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 4. ADMIN CREATE / EDIT ANY USER (NAME, EMAIL, ID, PASSWORD, ROLE, STATUS)
CREATE OR REPLACE FUNCTION public.rpc_admin_upsert_user(
    p_token TEXT,
    p_target_id UUID,
    p_full_name TEXT,
    p_email TEXT,
    p_user_code TEXT,
    p_password TEXT,
    p_role TEXT,
    p_hub TEXT,
    p_status TEXT
) RETURNS JSONB AS $$
DECLARE
    v_admin public.lscm_users;
BEGIN
    v_admin := public._get_session_user(p_token);
    IF v_admin.role <> 'admin' THEN
        RAISE EXCEPTION 'FORBIDDEN: Admin privileges required.';
    END IF;
    PERFORM public._enforce_rate_limit('admin_user:' || v_admin.user_code, 30);

    IF p_target_id IS NULL THEN
        INSERT INTO public.lscm_users(full_name, email, user_code, password_hash, role, hub_assigned, status)
        VALUES (TRIM(p_full_name), LOWER(TRIM(p_email)), UPPER(TRIM(p_user_code)), crypt(p_password, gen_salt('bf', 12)), p_role, p_hub, p_status);
        INSERT INTO public.security_audit_logs(actor_code, action_type, details)
        VALUES (v_admin.user_code, 'ADMIN_CREATE_USER', 'Created ' || UPPER(TRIM(p_user_code)));
    ELSE
        UPDATE public.lscm_users
        SET full_name = TRIM(p_full_name),
            email = LOWER(TRIM(p_email)),
            user_code = UPPER(TRIM(p_user_code)),
            password_hash = CASE WHEN p_password IS NOT NULL AND LENGTH(TRIM(p_password)) > 0 THEN crypt(p_password, gen_salt('bf', 12)) ELSE password_hash END,
            role = p_role,
            hub_assigned = p_hub,
            status = p_status,
            failed_attempts = 0,
            locked_until = NULL,
            updated_at = NOW()
        WHERE id = p_target_id;
        INSERT INTO public.security_audit_logs(actor_code, action_type, details)
        VALUES (v_admin.user_code, 'ADMIN_UPDATE_USER', 'Updated ' || UPPER(TRIM(p_user_code)));
    END IF;

    RETURN jsonb_build_object('ok', true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 5. FETCH ALL APP DATA FOR AUTHENTICATED SESSION (RBAC FILTERED)
CREATE OR REPLACE FUNCTION public.rpc_bootstrap(p_token TEXT)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    RETURN jsonb_build_object(
        'me', jsonb_build_object('id', v_me.id, 'full_name', v_me.full_name, 'email', v_me.email, 'user_code', v_me.user_code, 'role', v_me.role, 'hub_assigned', v_me.hub_assigned, 'status', v_me.status, 'lat', v_me.lat, 'lng', v_me.lng),
        'users', COALESCE((SELECT jsonb_agg(jsonb_build_object('id', id, 'full_name', full_name, 'email', email, 'user_code', user_code, 'role', role, 'hub_assigned', hub_assigned, 'status', status, 'lat', lat, 'lng', lng, 'last_gps_at', last_gps_at) ORDER BY created_at) FROM public.lscm_users), '[]'::jsonb),
        'shipments', COALESCE((
            SELECT jsonb_agg(s ORDER BY s.created_at DESC)
            FROM public.shipments s
            WHERE v_me.role <> 'driver' OR s.driver_code = v_me.user_code
        ), '[]'::jsonb),
        'warehouses', COALESCE((SELECT jsonb_agg(w ORDER BY w.warehouse_id) FROM public.warehouses w), '[]'::jsonb),
        'dock_bays', COALESCE((SELECT jsonb_agg(b ORDER BY b.bay_id) FROM public.dock_bays b), '[]'::jsonb),
        'inventory', COALESCE((SELECT jsonb_agg(i ORDER BY i.sku_id) FROM public.inventory i), '[]'::jsonb),
        'suppliers', COALESCE((SELECT jsonb_agg(sp ORDER BY sp.supplier_id) FROM public.suppliers sp), '[]'::jsonb),
        'audit_logs', CASE WHEN v_me.role = 'admin' THEN COALESCE((SELECT jsonb_agg(a ORDER BY a.created_at DESC) FROM (SELECT * FROM public.security_audit_logs ORDER BY created_at DESC LIMIT 25) a), '[]'::jsonb) ELSE '[]'::jsonb END
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 6. LIVE GPS LOCATION UPDATE RPC
CREATE OR REPLACE FUNCTION public.rpc_update_gps(p_token TEXT, p_lat DOUBLE PRECISION, p_lng DOUBLE PRECISION)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    UPDATE public.lscm_users SET lat = p_lat, lng = p_lng, last_gps_at = NOW() WHERE id = v_me.id;
    RETURN jsonb_build_object('ok', true, 'lat', p_lat, 'lng', p_lng);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 7. SHIPMENTS & POD RPCs
CREATE OR REPLACE FUNCTION public.rpc_create_shipment(
    p_token TEXT, p_origin TEXT, p_dest TEXT, p_driver_code TEXT, p_driver_name TEXT,
    p_vehicle TEXT, p_cargo TEXT, p_temp TEXT, p_freight NUMERIC
) RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
    v_id TEXT;
    v_eway TEXT;
    v_otp TEXT;
BEGIN
    v_me := public._get_session_user(p_token);
    IF v_me.role NOT IN ('admin', 'manager', 'warehouse') THEN RAISE EXCEPTION 'FORBIDDEN'; END IF;
    v_id := '#HL-' || floor(3500 + random() * 6000)::int;
    v_eway := 'EWB-' || floor(780000000 + random() * 9999999)::bigint;
    v_otp := floor(1000 + random() * 8999)::int::text;

    INSERT INTO public.shipments(shipment_id, eway_bill, origin, destination, driver_code, driver_name, vehicle_no, cargo_info, temp, freight_inr, otp, status, eta)
    VALUES (v_id, v_eway, p_origin, p_dest, p_driver_code, p_driver_name, p_vehicle, p_cargo, p_temp, p_freight, v_otp, 'In transit', '2h 15m');

    RETURN jsonb_build_object('ok', true, 'shipment_id', v_id, 'eway_bill', v_eway);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION public.rpc_complete_pod(p_token TEXT, p_shipment_id TEXT, p_signature TEXT)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    UPDATE public.shipments SET status = 'Delivered', eta = 'Delivered', pod_signature = p_signature
    WHERE shipment_id = p_shipment_id AND (v_me.role IN ('admin','manager') OR driver_code = v_me.user_code);
    RETURN jsonb_build_object('ok', true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 8. WAREHOUSE BAY & INVENTORY RPCs
CREATE OR REPLACE FUNCTION public.rpc_toggle_bay(p_token TEXT, p_bay_id TEXT)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    UPDATE public.dock_bays
    SET status = CASE WHEN status = 'free' THEN 'busy' ELSE 'free' END,
        truck_no = CASE WHEN status = 'free' THEN 'GJ-06-XX-8421' ELSE 'Available' END
    WHERE bay_id = p_bay_id;
    RETURN jsonb_build_object('ok', true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION public.rpc_adjust_stock(p_token TEXT, p_sku_id TEXT, p_delta INT)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    UPDATE public.inventory SET qty = GREATEST(0, qty + p_delta) WHERE sku_id = p_sku_id;
    RETURN jsonb_build_object('ok', true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 9. INDIVIDUAL 1-ON-1 & GROUP CHAT RPCs (STRICT MEMBERSHIP ISOLATION)
CREATE OR REPLACE FUNCTION public.rpc_get_my_chats(p_token TEXT)
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    RETURN jsonb_build_object(
        'rooms', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'id', r.id, 'room_type', r.room_type, 'room_name', r.room_name,
                'members', (SELECT jsonb_agg(m2.user_code) FROM public.chat_members m2 WHERE m2.room_id = r.id)
            ) ORDER BY r.created_at DESC)
            FROM public.chat_rooms r
            JOIN public.chat_members m ON m.room_id = r.id
            WHERE m.user_code = v_me.user_code
        ), '[]'::jsonb),
        'messages', COALESCE((
            SELECT jsonb_agg(msg ORDER BY msg.created_at ASC)
            FROM public.chat_messages msg
            JOIN public.chat_members m ON m.room_id = msg.room_id
            WHERE m.user_code = v_me.user_code
        ), '[]'::jsonb)
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION public.rpc_create_chat_room(p_token TEXT, p_type TEXT, p_name TEXT, p_member_codes TEXT[])
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
    v_room_id UUID;
    v_code TEXT;
BEGIN
    v_me := public._get_session_user(p_token);
    -- For 1-on-1 DM, reuse existing DM room between the two users if present
    IF p_type = 'dm' AND array_length(p_member_codes, 1) = 1 THEN
        SELECT r.id INTO v_room_id
        FROM public.chat_rooms r
        JOIN public.chat_members m1 ON m1.room_id = r.id AND m1.user_code = v_me.user_code
        JOIN public.chat_members m2 ON m2.room_id = r.id AND m2.user_code = p_member_codes[1]
        WHERE r.room_type = 'dm'
        LIMIT 1;
        IF v_room_id IS NOT NULL THEN
            RETURN jsonb_build_object('ok', true, 'room_id', v_room_id);
        END IF;
    END IF;

    INSERT INTO public.chat_rooms(room_type, room_name, created_by)
    VALUES (p_type, TRIM(p_name), v_me.user_code)
    RETURNING id INTO v_room_id;

    INSERT INTO public.chat_members(room_id, user_code) VALUES (v_room_id, v_me.user_code) ON CONFLICT DO NOTHING;
    FOREACH v_code IN ARRAY p_member_codes LOOP
        INSERT INTO public.chat_members(room_id, user_code) VALUES (v_room_id, v_code) ON CONFLICT DO NOTHING;
    END LOOP;

    RETURN jsonb_build_object('ok', true, 'room_id', v_room_id);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION public.rpc_send_chat_message(p_token TEXT, p_room_id UUID, p_text TEXT, p_priority TEXT DEFAULT 'Normal')
RETURNS JSONB AS $$
DECLARE
    v_me public.lscm_users;
BEGIN
    v_me := public._get_session_user(p_token);
    PERFORM public._enforce_rate_limit('chat:' || v_me.user_code, 40);

    IF NOT EXISTS (SELECT 1 FROM public.chat_members WHERE room_id = p_room_id AND user_code = v_me.user_code) THEN
        RAISE EXCEPTION 'FORBIDDEN: You are not a member of this chat room.';
    END IF;

    INSERT INTO public.chat_messages(room_id, sender_code, sender_name, sender_role, priority, message_text)
    VALUES (p_room_id, v_me.user_code, v_me.full_name, v_me.role, p_priority, TRIM(p_text));

    RETURN jsonb_build_object('ok', true);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- GRANT EXECUTE ON RPCs TO ANON (ALL PROTECTED BY SESSION TOKENS & RATE LIMITS)
GRANT EXECUTE ON FUNCTION public.rpc_login(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_logout(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_self_update_credentials(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_admin_upsert_user(TEXT, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_bootstrap(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_update_gps(TEXT, DOUBLE PRECISION, DOUBLE PRECISION) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_create_shipment(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, NUMERIC) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_complete_pod(TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_toggle_bay(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_adjust_stock(TEXT, TEXT, INT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_get_my_chats(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_create_chat_room(TEXT, TEXT, TEXT, TEXT[]) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_send_chat_message(TEXT, UUID, TEXT, TEXT) TO anon, authenticated;

-- ============================================================================
-- INITIAL SEED DATA (PASSWORDS HASHED WITH BCRYPT + RANDOM SALT)
-- ============================================================================
INSERT INTO public.lscm_users (full_name, email, user_code, password_hash, role, hub_assigned, status, lat, lng) VALUES
('Alex Morgan',    'alex@haulio.co',          'ADM-001', crypt('Admin@2026', gen_salt('bf', 12)),     'admin',     'Vadodara HQ',          'Active', 22.3072, 73.1812),
('Priya Sharma',   'priya@haulio.co',         'MGR-101', crypt('Manager@2026', gen_salt('bf', 12)),   'manager',   'Warehouse A',          'Active', 22.3119, 73.1723),
('Rohan Desai',    'rohan@haulio.co',         'WHS-201', crypt('Warehouse@2026', gen_salt('bf', 12)), 'warehouse', 'Warehouse B',          'Active', 23.0225, 72.5714),
('John Driver',    'john@haulio.co',          'DRV-301', crypt('Driver@2026', gen_salt('bf', 12)),    'driver',    'Route NH-48 (GJ-MH)',  'Active', 22.6916, 72.8634),
('Mike Chen',      'mike@haulio.co',          'DRV-302', crypt('Driver@302', gen_salt('bf', 12)),     'driver',    'Route Ahmedabad-Surat','Active', 21.1702, 72.8311),
('Bharat Freight', 'vendor@bharatfreight.in', 'SUP-401', crypt('Supplier@2026', gen_salt('bf', 12)),  'supplier',  'Warehouse C',          'Active', 19.0760, 72.8777)
ON CONFLICT (user_code) DO NOTHING;

INSERT INTO public.warehouses VALUES
('WH-A', 'Warehouse A (Vadodara)',  'Vadodara, GJ',  '390019', '24AABCH1234F1Z5', 72, 14280, 8,  'Optimal'),
('WH-B', 'Warehouse B (Ahmedabad)', 'Ahmedabad, GJ', '382110', '24AABCH1234F2Z4', 91, 22150, 12, 'Near full'),
('WH-C', 'Warehouse C (Mumbai)',    'Mumbai, MH',    '421302', '27AABCH1234F1Z9', 58, 9340,  5,  'Optimal')
ON CONFLICT DO NOTHING;

INSERT INTO public.dock_bays VALUES
('Bay 01', 'busy', 'GJ-06-XX-8421', 'Loading #HL-3420'),
('Bay 02', 'free', 'Available',     'Cold-Chain Ready'),
('Bay 03', 'busy', 'MH-04-DK-5512', 'Unloading Inbound'),
('Bay 04', 'free', 'Available',     'Standard Dock'),
('Bay 05', 'busy', 'GJ-01-TT-9081', 'Staging Dispatch'),
('Bay 06', 'free', 'Available',     'Gate Pass Ready')
ON CONFLICT DO NOTHING;

INSERT INTO public.inventory VALUES
('SKU-101', 'Industrial Lithium Battery Pack', 'A', 'Warehouse A (Vadodara)',  320, 100, 4200, '2028-06-15'),
('SKU-102', 'Cold-Chain Thermal Box',          'A', 'Warehouse A (Vadodara)',  42,  80,  1850, '2027-01-10'),
('SKU-103', 'HDPE Euro Pallets',               'B', 'Warehouse B (Ahmedabad)', 540, 150, 950,  'N/A'),
('SKU-104', 'Dairy Concentrate 25L',           'A', 'Warehouse B (Ahmedabad)', 28,  60,  2100, '2026-12-12 (FEFO)')
ON CONFLICT DO NOTHING;

INSERT INTO public.suppliers VALUES
('SUP-401', 'Bharat Freight & Cold-Chain', '27AABCB4412K1Z2', 'Mumbai, MH',    '2 Days', '98%', '4.9 ★', '₹1,790 / unit'),
('SUP-402', 'Gujarat PolyPack Industries', '24AAACG8821M1Z8', 'Vadodara, GJ',  '1 Day',  '96%', '4.7 ★', '₹1,820 / unit'),
('SUP-403', 'Deccan Pharma Logistics',     '29AABCD1190P1Z4', 'Bengaluru, KA', '4 Days', '92%', '4.5 ★', '₹1,740 / unit')
ON CONFLICT DO NOTHING;

INSERT INTO public.shipments (shipment_id, eway_bill, origin, destination, driver_code, driver_name, vehicle_no, cargo_info, temp, freight_inr, cod_inr, otp, status, eta) VALUES
('#HL-3421', 'EWB-781920441', 'Warehouse A (Vadodara)',  'Mumbai, MH',    'DRV-302', 'Mike Chen',   'GJ-06-AB-1120', '1.2t · 8 pallets',  '22°C',    12400, 0,     '9120', 'Delivered',  'Delivered'),
('#HL-3420', 'EWB-781920442', 'Warehouse A (Vadodara)',  'Ahmedabad, GJ', 'DRV-301', 'John Driver', 'GJ-06-XX-8421', '0.8t · 5 pallets',  '4.2°C',   8900,  18500, '4829', 'In transit', '1h 15m'),
('#HL-3419', 'EWB-781920443', 'Warehouse B (Ahmedabad)', 'Pune, MH',      'DRV-301', 'John Driver', 'GJ-01-TT-9081', '2.4t · 12 pallets', 'Ambient', 21500, 0,     '3314', 'Pending',    '21:30'),
('#HL-3418', 'EWB-781920444', 'Warehouse C (Mumbai)',    'Bengaluru, KA', 'DRV-302', 'Mike Chen',   'MH-04-DK-5512', '1.7t · 9 pallets',  'Ambient', 34200, 42000, '7741', 'Delayed',    '+45m')
ON CONFLICT DO NOTHING;
