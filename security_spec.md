# Security Specification — Duygu Gözütok Öğretmen Portalı

## 1. Data Invariants
1. **Default-Deny Baseline**: Every unspecified Firestore path denies both `read` and `write`.
2. **Public Classroom Read, Admin-Only Write**: Classroom content (settings, masked student names, attendance, homework tracking, games, homeworks, picker roster, lesson plans, resources) is publicly readable so students can visit and view the portal without signing in. No email, phone, address, or sensitive PII is stored in these collections.
3. **Strict Admin Gate**: Only a verified administrator (`request.auth != null && request.auth.token.email_verified == true && (request.auth.token.email == 'dudumi53@gmail.com' || exists(/databases/$(database)/documents/admins/$(request.auth.uid)))`) can create, update, or delete portal records.
4. **No Self-Assigned Admin Roles**: `/admins/{adminId}` denies all client `create`, `update`, and `delete` operations.
5. **Relational Integrity**: `attendanceRecords` and `homeworkTrackRecords` enforce `exists(/databases/$(database)/documents/students/$(incoming().studentId))` on create.
6. **Strict Schema & Bounds**: Every entity validates exact allowed keys (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update), field types, string lengths, enum allowlists, regex IDs (`^[a-zA-Z0-9_\-]+$`), URL schemes (`^https?://.+`), immutable `ownerId` / `createdAt`, and server timestamps (`request.time`).
7. **File Payload Guard**: `lessonPlans.fileData` is capped at `500000` characters to keep documents well beneath the 1 MiB Firestore document limit.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return `PERMISSION_DENIED`)
1. **Unauthenticated Write**: Anonymous visitor attempts `create` on `/games/g1` → DENIED.
2. **Unverified Admin Email Spoof**: Signed-in user with `email: "dudumi53@gmail.com"`, `email_verified: false` attempts `create` on `/homeworks/hw1` → DENIED.
3. **Self-Assigned Admin Escalation**: Non-admin signed-in user attempts `create` on `/admins/{theirUid}` → DENIED.
4. **Shadow Field Injection on Create**: Admin attempts `create` on `/games/g1` with extra field `isFeatured: true` → DENIED (`hasOnly`).
5. **Shadow Field Injection on Update**: Admin attempts `update` on `/resources/r1` adding `extraField: "x"` → DENIED (`affectedKeys().hasOnly`).
6. **Owner UID Spoofing**: Admin attempts `create` on `/students/s1` with `ownerId: "other-uid"` → DENIED (`ownerId == request.auth.uid`).
7. **Immutable Field Mutation**: Admin attempts `update` on `/homeworks/hw1` changing `createdAt` or `ownerId` → DENIED.
8. **XSS Protocol Injection**: Admin attempts `create` on `/games/g2` with `url: "javascript:alert(1)"` → DENIED (`matches('^https?://.+')`).
9. **ID Poisoning Attack**: Admin attempts `create` on `/students/invalid$id!with*badchars` → DENIED (`isValidId`).
10. **Denial-of-Wallet String Bloat**: Admin attempts `create` on `/resources/r2` with a 50,000-character `title` → DENIED (`title.size() <= 100`).
11. **Invalid Enum Injection**: Admin attempts `create` on `/attendanceRecords/2026-12-21_s1` with `mon: "hacked"` → DENIED (enum allowlist).
12. **Client Timestamp Forgery**: Admin attempts `create` on `/homeworks/hw2` with client-provided `createdAt` timestamp not equal to `request.time` → DENIED (`incoming().createdAt == request.time`).

## 3. Manual Verification Checklist
- Verify `eslint` with `@firebase/eslint-plugin-security-rules` reports 0 errors on `firestore.rules`.
- Verify admin (`dudumi53@gmail.com`, verified Google login) can CRUD across all 9 active collections.
- Verify unauthenticated students can read all classroom content and are denied any write.
- Verify all 12 adversarial payloads above are rejected by the drafted rules.
