/**
 * Full-viewport transition state for the auth round-trip (session
 * restore, code exchange, redirect to the OP login page). Mirrors the
 * pending state of the server-rendered login page so the whole
 * sign-in flow reads as one motion.
 */
export function AuthSplash({ message }: { message: string }) {
  return (
    <div className="cim-auth-splash" role="status" aria-live="polite">
      <div className="cim-auth-splash__card">
        <span className="cim-auth-splash__spinner" aria-hidden="true" />
        <p className="cim-auth-splash__message">{message}</p>
      </div>
    </div>
  );
}
