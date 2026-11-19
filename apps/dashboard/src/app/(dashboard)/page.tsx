import { redirect } from 'next/navigation';
import { cookies } from 'next/headers';

export default async function DashboardRootPage() {
  const cookieStore = await cookies();
  const refreshToken = cookieStore.get('sug_refresh_token');

  if (!refreshToken?.value) {
    redirect('/login');
  }

  redirect('/overview');
}
