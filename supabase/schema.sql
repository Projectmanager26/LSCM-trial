-- ============================================================================
-- HAULIO LSCM ENTERPRISE - SUPABASE POSTGRESQL SCHEMA WITH STRICT RLS & RBAC
-- ============================================================================
-- Essential User Fields: Name, Email, User_Code (ID), Password_Hash (Pass), Role

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. USERS / PROFILES TABLE
CREATE TABLE IF NOT EXISTS public.lscm_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    auth_uid UUID UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    user_code TEXT UNIQUE NOT NULL, -- Custom User ID (e.g., ADM-001, DRV-104)
    password_hash TEXT NOT NULL,   -- Bcrypt/SHA-256 salted hash for standalone/hybrid auth
    role TEXT NOT NULL CHECK (role IN ('admin', 'manager', 'warehouse', 'driver', 'supplier')),
    hub_assigned TEXT DEFAULT 'Vadodara HQ',
    status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'On leave', 'Inactive', 'Suspended')),
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    last_active TIMESTAMPTZ DEFAULT NOW(),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. WAREHOUSES & DOCK BAYS
CREATE TABLE IF NOT EXISTS public.warehouses (
    warehouse_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    state TEXT NOT NULL,
    pin_code VARCHAR(6) NOT NULL,
    gstin VARCHAR(15) NOT NULL,
    capacity_pct INT NOT NULL DEFAULT 50,
    total_skus INT NOT NULL DEFAULT 0,
    inbound_trucks INT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Optimal'
);

-- 3. INVENTORY (ABC/XYZ & FEFO EXPIRY TRACKING)
CREATE TABLE IF NOT EXISTS public.inventory (
    sku_id TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    category TEXT NOT NULL,
    abc_class CHAR(1) CHECK (abc_class IN ('A', 'B', 'C')),
    warehouse_id TEXT REFERENCES public.warehouses(warehouse_id),
    qty_on_hand INT NOT NULL DEFAULT 0,
    reorder_level INT NOT NULL DEFAULT 50,
    unit_cost_inr NUMERIC(12,2) NOT NULL,
    expiry_date DATE,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 4. SUPPLIERS & PROCUREMENT
CREATE TABLE IF NOT EXISTS public.suppliers (
    supplier_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    gstin VARCHAR(15) NOT NULL,
    city TEXT NOT NULL,
    lead_time_days INT NOT NULL,
    rating NUMERIC(2,1) NOT NULL,
    on_time_pct INT NOT NULL
);

-- 5. SHIPMENTS, FLEET, E-WAY BILL & COLD-CHAIN TELEMETRY
CREATE TABLE IF NOT EXISTS public.shipments (
    shipment_id TEXT PRIMARY KEY,
    origin_hub TEXT NOT NULL,
    destination TEXT NOT NULL,
    driver_user_code TEXT REFERENCES public.lscm_users(user_code),
    driver_name TEXT NOT NULL,
    vehicle_no TEXT NOT NULL,
    eway_bill_no TEXT NOT NULL,
    hsn_code TEXT NOT NULL,
    cargo_weight_tons NUMERIC(6,2) NOT NULL,
    pallets INT NOT NULL,
    freight_inr NUMERIC(12,2) NOT NULL,
    cod_amount_inr NUMERIC(12,2) DEFAULT 0,
    temp_celsius NUMERIC(4,1),
    co2_kg NUMERIC(8,2),
    handover_otp VARCHAR(6) NOT NULL,
    pod_signature_data TEXT,
    status TEXT NOT NULL CHECK (status IN ('Delivered', 'In transit', 'Pending', 'Delayed', 'OS&D Claim')),
    eta TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. INBUILT CHAT & COMMAND CENTER
CREATE TABLE IF NOT EXISTS public.chat_messages (
    msg_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel TEXT NOT NULL DEFAULT '#general-dispatch',
    sender_code TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sender_role TEXT NOT NULL,
    priority TEXT DEFAULT 'Normal' CHECK (priority IN ('Normal', 'Urgent', 'Delay', 'POD')),
    shipment_ref TEXT,
    message_text TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 7. SECURITY AUDIT & RATE LIMIT LOGS
CREATE TABLE IF NOT EXISTS public.security_audit_logs (
    log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_code TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_user_code TEXT,
    ip_address TEXT,
    details TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- ============================================================================
ALTER TABLE public.lscm_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.warehouses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.suppliers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shipments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_logs ENABLE ROW LEVEL SECURITY;

-- Helper Function: Check Current User Role
CREATE OR REPLACE FUNCTION public.get_my_role()
RETURNS TEXT AS $$
  SELECT role FROM public.lscm_users WHERE auth_uid = auth.uid() LIMIT 1;
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- USERS RLS:
-- 1) Admin has FULL access to all users (can update any user's ID, Name, Email, Password, Role)
CREATE POLICY "admin_all_users" ON public.lscm_users
    FOR ALL USING (public.get_my_role() = 'admin');

-- 2) Every authenticated user can read basic directory & update ONLY their OWN record (user_code, password_hash, full_name, email)
CREATE POLICY "users_read_directory" ON public.lscm_users
    FOR SELECT USING (auth.role() = 'authenticated');

CREATE POLICY "users_update_self" ON public.lscm_users
    FOR UPDATE USING (auth_uid = auth.uid())
    WITH CHECK (auth_uid = auth.uid());

-- SHIPMENTS RLS:
-- Admin & Manager see all; Drivers see assigned shipments; Warehouse sees hub shipments
CREATE POLICY "shipments_staff_all" ON public.shipments
    FOR ALL USING (public.get_my_role() IN ('admin', 'manager', 'warehouse'));

CREATE POLICY "shipments_driver_assigned" ON public.shipments
    FOR SELECT USING (
        public.get_my_role() = 'driver' AND
        driver_user_code = (SELECT user_code FROM public.lscm_users WHERE auth_uid = auth.uid())
    );

CREATE POLICY "shipments_driver_update_pod" ON public.shipments
    FOR UPDATE USING (
        public.get_my_role() = 'driver' AND
        driver_user_code = (SELECT user_code FROM public.lscm_users WHERE auth_uid = auth.uid())
    );

-- WAREHOUSES, INVENTORY, SUPPLIERS & CHAT RLS:
CREATE POLICY "wh_read_all" ON public.warehouses FOR SELECT USING (auth.role() = 'authenticated');
CREATE POLICY "wh_write_ops" ON public.warehouses FOR ALL USING (public.get_my_role() IN ('admin', 'manager', 'warehouse'));

CREATE POLICY "inv_read_all" ON public.inventory FOR SELECT USING (auth.role() = 'authenticated');
CREATE POLICY "inv_write_ops" ON public.inventory FOR ALL USING (public.get_my_role() IN ('admin', 'manager', 'warehouse'));

CREATE POLICY "sup_read_all" ON public.suppliers FOR SELECT USING (auth.role() = 'authenticated');
CREATE POLICY "sup_write_ops" ON public.suppliers FOR ALL USING (public.get_my_role() IN ('admin', 'manager', 'supplier'));

CREATE POLICY "chat_read_all" ON public.chat_messages FOR SELECT USING (auth.role() = 'authenticated');
CREATE POLICY "chat_insert_auth" ON public.chat_messages FOR INSERT WITH CHECK (auth.role() = 'authenticated');

CREATE POLICY "audit_admin_only" ON public.security_audit_logs FOR ALL USING (public.get_my_role() = 'admin');

-- ============================================================================
-- SECURE STORED PROCEDURES (SELF & ADMIN CREDENTIAL UPDATES)
-- ============================================================================
-- Allows any user to update their own User ID (user_code) & Password securely
CREATE OR REPLACE FUNCTION public.update_own_credentials(
    p_new_user_code TEXT,
    p_new_password_hash TEXT
) RETURNS VOID AS $$
BEGIN
    UPDATE public.lscm_users
    SET user_code = COALESCE(NULLIF(TRIM(p_new_user_code), ''), user_code),
        password_hash = COALESCE(NULLIF(TRIM(p_new_password_hash), ''), password_hash),
        updated_at = NOW()
    WHERE auth_uid = auth.uid();

    INSERT INTO public.security_audit_logs(actor_code, action_type, target_user_code, details)
    VALUES (p_new_user_code, 'SELF_CREDENTIAL_UPDATE', p_new_user_code, 'User updated own ID/Password');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Allows Admin to update ANY user's Name, Email, User ID, Password, or Role
CREATE OR REPLACE FUNCTION public.admin_update_user_credentials(
    p_target_id UUID,
    p_full_name TEXT,
    p_email TEXT,
    p_user_code TEXT,
    p_password_hash TEXT,
    p_role TEXT
) RETURNS VOID AS $$
BEGIN
    IF public.get_my_role() <> 'admin' THEN
        RAISE EXCEPTION 'Unauthorized: Admin privileges required';
    END IF;

    UPDATE public.lscm_users
    SET full_name = p_full_name,
        email = p_email,
        user_code = p_user_code,
        password_hash = CASE WHEN p_password_hash <> '' THEN p_password_hash ELSE password_hash END,
        role = p_role,
        updated_at = NOW()
    WHERE id = p_target_id;

    INSERT INTO public.security_audit_logs(actor_code, action_type, target_user_code, details)
    VALUES ('ADMIN', 'ADMIN_CREDENTIAL_OVERRIDE', p_user_code, 'Admin updated user record & credentials');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
