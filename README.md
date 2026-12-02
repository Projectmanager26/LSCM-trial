# Haulio LSCM Enterprise — Publish-Ready Package

Complete Logistics & Supply Chain Management (LSCM) platform with **Dark/Editorial/Midnight Theme Studio**, **Live Custom Color Picker**, **5 Role-Based Views**, **Inbuilt Team & Shipment Chat**, **Fleet/Driver Telemetry & E-Signature POD**, and **Enterprise Security (Rate Limiting, RLS, Brute-Force Lockout, Admin & Self Credential Management)**.

## Included Files
- `index.html` — Complete full-stack LSCM application (ready for static/Vercel hosting with optional Supabase live sync).
- `vercel.json` — Production HTTP security headers (`HSTS`, `X-Frame-Options: DENY`, `nosniff`, `Permissions-Policy`).
- `api/security-gateway.js` — Vercel Serverless sliding-window rate limiter & payload sanitizer.
- `supabase/schema.sql` — PostgreSQL tables, Row-Level Security (RLS) policies, and `SECURITY DEFINER` RPCs for credential updates.

## Default Demo Accounts (Login Screen or Instant Role Switcher)
All users have **Name**, **Email**, **User ID**, and **Password**:
| Role | Name | Email | User ID | Password |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | Alex Morgan | `alex@haulio.in` | `ADM-001` | `Admin@2026` |
| **Manager** | Priya Sharma | `priya@haulio.in` | `MGR-101` | `Manager@2026` |
| **Warehouse** | Rohan Desai | `rohan@haulio.in` | `WHS-201` | `Warehouse@2026` |
| **Driver** | John Driver | `john@haulio.in` | `DRV-301` | `Driver@2026` |
| **Supplier** | Bharat Freight Co. | `vendor@bharatfreight.in` | `SUP-401` | `Supplier@2026` |

## Credential & Access Controls
1. **Admin Super-Control (`Users & Security` Tab):** Admin can create new users, edit **any** user's **Name, Email, User ID, Password, Role, or Status**, or unlock rate-limited accounts.
2. **Self-Service Credential Update (`Settings` Tab):** Any logged-in user (Admin, Manager, Warehouse, Driver, Supplier) can change their **own User ID and Password** (with current password verification & password strength meter).
