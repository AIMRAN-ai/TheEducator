import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";
import { normalizeRole } from "@/lib/auth/roles";

const isProtectedRoute = createRouteMatcher([
  "/dashboard(.*)",
  "/portal(.*)",
  "/api/admin(.*)",
  "/api/teacher(.*)",
  "/api/parent(.*)",
  "/api/student(.*)",
]);

const routeRoleRules: Array<{ match: RegExp; roles: string[] }> = [
  { match: /^\/crm/, roles: ["ADMIN"] },
  { match: /^\/management/, roles: ["ADMIN"] },
  { match: /^\/dashboard/, roles: ["ADMIN", "TEACHER"] },
  { match: /^\/portal\/student/, roles: ["STUDENT", "PARENT", "ADMIN"] },
  { match: /^\/portal\/parent/, roles: ["PARENT", "ADMIN"] },
  { match: /^\/portal\/teacher/, roles: ["TEACHER", "ADMIN"] },
  { match: /^\/api\/admin/, roles: ["ADMIN"] },
  { match: /^\/api\/teacher/, roles: ["TEACHER", "ADMIN"] },
  { match: /^\/api\/parent/, roles: ["PARENT", "ADMIN"] },
  { match: /^\/api\/student/, roles: ["STUDENT", "PARENT", "ADMIN"] },
];

export default clerkMiddleware(async (auth, req) => {
  if (!isProtectedRoute(req)) {
    return NextResponse.next();
  }

  const authState = await auth();
  if (!authState.userId) {
    await auth.protect();
    return NextResponse.next();
  }

  const role = normalizeRole((authState.sessionClaims as { metadata?: { role?: string } } | undefined)?.metadata?.role);
  const pathname = req.nextUrl.pathname;
  const rule = routeRoleRules.find((entry) => entry.match.test(pathname));

  if (!rule || !role || !rule.roles.includes(role)) {
    return NextResponse.redirect(new URL("/", req.url));
  }

  return NextResponse.next();
});

export const config = {
  matcher: ["/((?!_next|.*\\..*).*)"],
};
