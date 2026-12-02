# Haulio LSCM — Zero-Trust Production Package

## 1. Run the SQL Schema in Supabase (Required First Step)
1. Open your Supabase Dashboard (`eldgpjcehbrisfyzlhlx.supabase.co`) -> **SQL Editor**.
2. Paste and run the entire contents of `supabase/schema.sql`.
3. This creates all tables, enables **strict RLS** (revoking all direct `anon` table access), installs `pgcrypto` **bcrypt (12 rounds) + random salt** hashing, server-side rate limiting, brute-force lockout, and all `SECURITY DEFINER` RPCs.

## 2. Initial Bootstrap Login Credentials (Change Immediately After Login)
No credentials are exposed on the login screen. Use one of these initial seeded accounts to sign in, then update your ID/Password in **My ID & Pass**:
- **Admin:** `ADM-001` / `Admin@2026`
- **Manager:** `MGR-101` / `Manager@2026`
- **Warehouse:** `WHS-201` / `Warehouse@2026`
- **Driver 1:** `DRV-301` / `Driver@2026`
- **Driver 2:** `DRV-302` / `Driver@302`
- **Supplier:** `SUP-401` / `Supplier@2026`

## 3. Deploy to GitHub + Vercel
Push the extracted folder to GitHub and import it into Vercel (Framework Preset: **Other**).
