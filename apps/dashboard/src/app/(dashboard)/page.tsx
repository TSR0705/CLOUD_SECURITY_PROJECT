import { redirect } from 'next/navigation';
import { cookies } from 'next/headers';

export default async function DashboardRootPage() {
  const cookieStore = await cookies();
  const refreshToken = cookieStore.get('sug_refresh_token');

  if (!refreshToken?.value) {
    // Visitors without an operator session see the public product page; operators sign in at /login.
    redirect('/welcome');
  }

  redirect('/overview');
}
