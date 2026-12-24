# SOY GEOIA.EDU — Security Rules Specification

## Core Security Invariants
1. **Deny by default:** All paths not explicitly matched fail closed.
2. **Strict PII isolation:** `users/{uid}` is readable and writable **only** by `request.auth.uid == uid` (`get`, `create`, `update`). Collection `list` on `users` is denied.
3. **No privilege escalation from profile role:** `users/{uid}.role` is strictly validated against the declarative allowlist `['Docente', 'Estudiante', 'Investigador/a', 'Visitante']` and is **never** referenced for authorization decisions.
4. **Bounded bookmark storage:** Bookmarks live in `/users/{uid}/bookmarks/{bookmarkId}` (subcollection) rather than an unbounded array inside `users/{uid}`. Owner-only `get`, `list`, `create`, `delete`.
5. **Verified-email gate on submissions:** `/submissions/{submissionId}` `create` requires `request.auth != null && request.auth.token.email_verified == true`.
6. **Owner-scoped submission listing:** `/submissions` `list` enforces `resource.data.uid == request.auth.uid`, preventing cross-user scraping.
7. **Server-enforced timestamps & workflow status:** `createdAt == request.time` on creates, `updatedAt == request.time` on updates, and `status == 'En revisión'` on submission creation.
8. **Immutable core fields:** `uid`, `email` (when locked), and `createdAt` cannot be modified after creation. `submissions` cannot be edited or deleted by clients after submission.
9. **Path ID & schema strictness:** `isValidId()` (`^[a-zA-Z0-9_\-]+$`, `size() <= 128`) on single-document operations; `keys().hasOnly(...)` and explicit string lengths on all creates/updates.

## Adversarial Payloads to Reject
1. Unauthenticated `get` on `/users/u1` → DENY.
2. Authenticated user `u2` attempting `get` or `update` on `/users/u1` → DENY.
3. User `u1` attempting `list` on `/users` → DENY.
4. User `u1` creating `/users/u1` with invalid role `"Admin"` → DENY.
5. User `u1` creating `/users/u1` with extra injected field `isAdmin: true` → DENY.
6. User `u1` updating `/users/u1` modifying `uid` or `createdAt` → DENY.
7. User `u2` creating or reading `/users/u1/bookmarks/b1` → DENY.
8. User `u1` creating `/users/u1/bookmarks/bad..id` (invalid chars) → DENY.
9. Authenticated user with `email_verified: false` creating `/submissions/s1` → DENY.
10. Verified user creating `/submissions/s1` with spoofed `uid: "other"` → DENY.
11. Verified user creating `/submissions/s1` with `status: "Publicado"` → DENY.
12. Verified user attempting `list` on `/submissions` without `where('uid', '==', auth.uid)` → DENY.
