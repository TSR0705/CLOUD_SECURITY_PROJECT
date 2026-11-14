export default function Loading() {
  return (
    <div className="flex h-64 w-full items-center justify-center">
      <div className="flex flex-col items-center gap-2.5">
        <div className="h-5 w-5 animate-spin rounded-full border-2 border-[var(--color-accent)] border-t-transparent" />
        <span className="font-mono text-xs text-[var(--color-text-secondary)]">
          LOADING TELEMETRY...
        </span>
      </div>
    </div>
  );
}
