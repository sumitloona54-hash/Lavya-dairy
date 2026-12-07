/**
 * Payload-First Security TDD Spec for Lavya Dairy Farm Manager Firestore Rules.
 * Verifies the "Dirty Dozen" adversarial payloads against the Eight Pillars.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_PAYLOADS: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Unauthenticated read denied',
    operation: 'get',
    path: '/farms/farmer1/animals/animal-1',
    auth: null,
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified email farm create denied',
    operation: 'create',
    path: '/farms/farmer1',
    auth: { uid: 'farmer1', email_verified: false },
    payload: { ownerId: 'farmer1', farmName: 'Lavya Dairy' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Cross-tenant animal read denied',
    operation: 'get',
    path: '/farms/farmer2/animals/animal-1',
    auth: { uid: 'farmer1', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Identity spoofing ownerId denied',
    operation: 'create',
    path: '/farms/farmer1/animals/animal-9',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { ownerId: 'farmer2', tagId: 'HR-9', name: 'Spoof' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Shadow field injection denied',
    operation: 'create',
    path: '/farms/farmer1/feedItems/feed-9',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { ownerId: 'farmer1', nameEn: 'Turi', isAdmin: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'ID poisoning with invalid characters denied',
    operation: 'create',
    path: '/farms/farmer1/animals/bad$id!@#',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { ownerId: 'farmer1', tagId: 'HR-1', name: 'BadId' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Oversized string denial-of-wallet denied',
    operation: 'create',
    path: '/farms/farmer1/animals/animal-big',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { ownerId: 'farmer1', name: 'A'.repeat(200) },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Orphaned milkLog without parent farm denied',
    operation: 'create',
    path: '/farms/ghostUser/milkLogs/ml-1',
    auth: { uid: 'ghostUser', email_verified: true },
    payload: { ownerId: 'ghostUser', liters: 10 },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Immutable createdAt tampering denied',
    operation: 'update',
    path: '/farms/farmer1/animals/animal-1',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { createdAt: '2020-01-01T00:00:00Z' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Client-forged timestamp on create denied',
    operation: 'create',
    path: '/farms/farmer1/milkLogs/ml-2',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { ownerId: 'farmer1', createdAt: '2020-01-01' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Value poisoning on transaction update denied',
    operation: 'update',
    path: '/farms/farmer1/transactions/tx-1',
    auth: { uid: 'farmer1', email_verified: true },
    payload: { paymentStatus: 'InvalidStatus', paidAmount: 'NaN' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Cross-tenant list scraping denied',
    operation: 'list',
    path: '/farms/farmer2/transactions',
    auth: { uid: 'farmer1', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
];
