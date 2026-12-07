# Lavya Dairy Farm Manager — Firestore Security Specification

## 1. Data Invariants
1. **Farm Ownership Isolation**: Every farm document at `/farms/{farmId}` is strictly owned by `request.auth.uid == farmId` with `ownerId == request.auth.uid`.
2. **Master Gate Relational Sync**: Every subcollection document under `/farms/{farmId}/animals/{animalId}`, `/farms/{farmId}/milkLogs/{logId}`, `/farms/{farmId}/feedItems/{itemId}`, and `/farms/{farmId}/transactions/{txId}` requires the parent `/farms/{farmId}` document to exist with `ownerId == request.auth.uid`.
3. **Verified Identity**: All read and write operations require `request.auth != null && request.auth.token.email_verified == true`.
4. **Immutable Ownership & Timestamps**: `ownerId` and `createdAt` can never be mutated after creation; server timestamps (`request.time`) are enforced on `createdAt` / `updatedAt`.
5. **Strict Schema & Bounds**: Unknown shadow fields are rejected via `hasOnly()`; all strings enforce strict `.size()` caps matching `firebase-blueprint.json`; all single-document IDs enforce `isValidId()`.

## 2. The Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Read**: `GET /farms/uid1/animals/a1` with `auth == null`.
2. **Unverified Email Write**: `CREATE /farms/uid1` with `auth.uid == 'uid1'` and `email_verified == false`.
3. **Cross-Tenant Farm Read**: `GET /farms/uid2/transactions/tx1` as `uid1`.
4. **Identity Spoofing**: `CREATE /farms/uid1/animals/a1` with `ownerId: "uid2"`.
5. **Shadow Field Injection**: `CREATE /farms/uid1/animals/a1` including `"isAdmin": true`.
6. **ID Poisoning**: `CREATE /farms/uid1/animals/../../etc/passwd` or 200-char ID.
7. **Resource Exhaustion String**: `CREATE /farms/uid1/animals/a1` with 2000-char `notes`.
8. **Orphaned Subcollection Write**: `CREATE /farms/uid1/milkLogs/m1` when `/farms/uid1` does not exist.
9. **Immutable Timestamp Tampering**: `UPDATE /farms/uid1/animals/a1` changing `createdAt`.
10. **Forged Client Timestamp**: `CREATE /farms/uid1/milkLogs/m1` with `createdAt: "2020-01-01"`.
11. **Value Poisoning on Update**: `UPDATE /farms/uid1/transactions/tx1` setting `paidAmount: "one hundred"` or invalid `paymentStatus: "Hacked"`.
12. **Blanket List Scraping**: `LIST /farms/uid2/milkLogs` as `uid1` without matching `ownerId`.
