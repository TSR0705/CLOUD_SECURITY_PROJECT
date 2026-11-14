import Link from 'next/link';
import { ArrowLeft, FileQuestion } from 'lucide-react';
import { Button } from '../components/ui/button';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/card';

export default function NotFound() {
  return (
    <div className="flex min-h-[50vh] w-full items-center justify-center p-4">
      <Card className="max-w-md border-[var(--color-border)] bg-[var(--color-surface)] shadow-lg text-center">
        <CardHeader className="flex flex-col items-center">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[var(--color-surface-hover)] border border-[var(--color-border)] text-[var(--color-text-secondary)] mb-2">
            <FileQuestion className="h-5 w-5" />
          </div>
          <CardTitle className="text-base font-semibold">404 — Endpoint Not Found</CardTitle>
          <CardDescription>
            The requested control plane screen or resource path does not exist.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Link href="/overview" className="block">
            <Button variant="accent" size="sm" className="w-full gap-2">
              <ArrowLeft className="h-4 w-4" />
              <span>Return to Overview</span>
            </Button>
          </Link>
        </CardContent>
      </Card>
    </div>
  );
}
