-- ============================================================================
-- HAULIO LSCM - SUPABASE POSTGRESQL SCHEMA, RLS POLICIES & SEED DATA
-- ============================================================================
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS public.lscm_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    user_code TEXT UNIQUE NOT NULL,
    password_plain TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'manager', 'warehouse', 'driver', 'supplier')),
    hub_assigned TEXT DEFAULT 'HQ',
    status TEXT NOT NULL DEFAULT 'Active',
    last_active TEXT DEFAULT 'Just now',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.shipments (
    shipment_id TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    driver_code TEXT NOT NULL,
    driver_name TEXT NOT NULL,
    vehicle_no TEXT NOT NULL,
    eway_bill TEXT NOT NULL,
    cargo_info TEXT NOT NULL,
    temp TEXT DEFAULT 'Ambient',
    freight_inr NUMERIC(12,2) DEFAULT 0,
    cod_inr NUMERIC(12,2) DEFAULT 0,
    otp VARCHAR(6) DEFAULT '4829',
    status TEXT NOT NULL,
    eta TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.inventory (
    sku_id TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    abc_class CHAR(1) NOT NULL,
    warehouse TEXT NOT NULL,
    qty INT NOT NULL,
    reorder_level INT NOT NULL,
    unit_cost NUMERIC(12,2) NOT NULL,
    expiry_date TEXT DEFAULT 'N/A'
);

CREATE TABLE IF NOT EXISTS public.chat_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sender_code TEXT NOT NULL,
    sender_role TEXT NOT NULL,
    priority TEXT DEFAULT 'Normal',
    message_text TEXT NOT NULL,
    time_label TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE public.lscm_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shipments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;

-- Public/Anon policies for instant publishable-key live sync
CREATE POLICY "anon_read_users" ON public.lscm_users FOR SELECT USING (true);
CREATE POLICY "anon_write_users" ON public.lscm_users FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "anon_all_shipments" ON public.shipments FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "anon_all_inventory" ON public.inventory FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "anon_all_chat" ON public.chat_messages FOR ALL USING (true) WITH CHECK (true);

INSERT INTO public.lscm_users (full_name, email, user_code, password_plain, role, hub_assigned, status) VALUES
('Alex Morgan', 'alex@haulio.co', 'ADM-001', 'Admin@2026', 'admin', 'HQ', 'Active'),
('Priya Sharma', 'priya@haulio.co', 'MGR-101', 'Manager@2026', 'manager', 'Warehouse A', 'Active'),
('Rohan Desai', 'rohan@haulio.co', 'WHS-201', 'Warehouse@2026', 'warehouse', 'Warehouse B', 'Active'),
('John Driver', 'john@haulio.co', 'DRV-301', 'Driver@2026', 'driver', 'Route 07', 'Active'),
('Sara Patel', 'sara@haulio.co', 'DRV-302', 'Driver@302', 'driver', 'Route 09', 'On leave'),
('Mike Chen', 'mike@haulio.co', 'DRV-303', 'Driver@303', 'driver', 'Route 12', 'Active'),
('Bharat Freight', 'vendor@bharatfreight.in', 'SUP-401', 'Supplier@2026', 'supplier', 'Warehouse C', 'Active')
ON CONFLICT (user_code) DO NOTHING;
