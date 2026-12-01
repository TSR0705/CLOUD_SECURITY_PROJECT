import { redirect } from 'next/navigation';
import { cookies } from 'next/headers';

// Lives outside the (dashboard) route group so the operator layout's client-side sign-in redirect
// cannot run before this server redirect (visitors at / were sent to /login instead of /welcome).
export default async function RootPage() {
  const cookieStore = await cookies();
  const refreshToken = cookieStore.get('sug_refresh_token');

  if (!refreshToken?.value) {
    // Visitors without an operator session see the public product page; operators sign in at /login.
    redirect('/welcome');
  }

  redirect('/overview');
}
