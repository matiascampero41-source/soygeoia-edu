/**
 * Specification test cases for SOY GEOIA.EDU Firestore Security Rules.
 * Run with @firebase/rules-unit-testing against the Firestore emulator in CI.
 */
export interface RuleTestCase {
  id: string;
  description: string;
  path: string;
  operation: "get" | "list" | "create" | "update" | "delete";
  auth: { uid: string; email?: string; email_verified?: boolean } | null;
  expected: "allow" | "deny";
}

export const SECURITY_RULE_TEST_CASES: RuleTestCase[] = [
  {
    id: "users-unauth-get",
    description: "Unauthenticated user cannot read /users/u1",
    path: "/users/u1",
    operation: "get",
    auth: null,
    expected: "deny",
  },
  {
    id: "users-cross-user-get",
    description: "User u2 cannot read /users/u1 profile (PII isolation)",
    path: "/users/u1",
    operation: "get",
    auth: { uid: "u2", email: "u2@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "users-no-list",
    description: "Listing /users collection is prohibited",
    path: "/users",
    operation: "list",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "users-owner-create-valid-role",
    description: "Owner can create profile with valid declarative role",
    path: "/users/u1",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: false },
    expected: "allow",
  },
  {
    id: "users-reject-admin-role",
    description: "Owner cannot create profile with unauthorized role 'Admin'",
    path: "/users/u1",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "bookmarks-owner-create",
    description: "Owner can save bookmark in subcollection",
    path: "/users/u1/bookmarks/bib-01",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: false },
    expected: "allow",
  },
  {
    id: "bookmarks-cross-user-deny",
    description: "User u2 cannot read or write u1 bookmarks",
    path: "/users/u1/bookmarks/bib-01",
    operation: "get",
    auth: { uid: "u2", email: "u2@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "submissions-unverified-deny",
    description: "Unverified email user cannot create submission",
    path: "/submissions/sub-01",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: false },
    expected: "deny",
  },
  {
    id: "submissions-verified-allow",
    description: "Verified email user can create submission with status 'En revisión'",
    path: "/submissions/sub-01",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "allow",
  },
  {
    id: "submissions-spoofed-uid-deny",
    description: "Verified user cannot create submission with another uid",
    path: "/submissions/sub-02",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "submissions-tamper-status-deny",
    description: "Verified user cannot force status 'Publicado'",
    path: "/submissions/sub-03",
    operation: "create",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "deny",
  },
  {
    id: "submissions-immutable-update-deny",
    description: "Client cannot update submitted contribution",
    path: "/submissions/sub-01",
    operation: "update",
    auth: { uid: "u1", email: "u1@example.com", email_verified: true },
    expected: "deny",
  },
];
