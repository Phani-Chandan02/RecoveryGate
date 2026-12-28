import { useState, type FormEvent } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { GlassButton } from "./ui/GlassButton";
import { GlassCard } from "./ui/GlassCard";
import { ErrorAlert } from "./ui/StateViews";

export function AuthLoginView() {
  const { login, error, isLoading } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !password) return;
    try {
      await login(email.trim(), password);
    } catch {
      // handled in AuthContext state
    }
  };

  return (
    <div className="min-h-[100svh] rg-ambient-canvas flex items-center justify-center p-6">
      <GlassCard variant="elevated" className="w-full max-w-md p-7">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-11 w-11 rounded-2xl bg-teal-400/15 border border-teal-300/35 flex items-center justify-center">
            <ShieldCheck className="h-6 w-6 text-teal-300" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">RecoveryGate</h1>
            <p className="text-xs text-slate-400">
              Cyber Recovery Readiness &amp; Assurance Console
            </p>
          </div>
        </div>

        <p className="text-sm text-slate-300 mb-5 leading-relaxed">
          Sign in with your RBAC credentials. Cluster kubeconfigs, private signing keys, and
          Kubernetes Secret values are never exposed to the browser.
        </p>

        {error && (
          <div className="mb-4">
            <ErrorAlert error={new Error(error)} context="Sign-In" />
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div>
            <label htmlFor="rg-login-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Account Email
            </label>
            <input
              id="rg-login-email"
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@recoverygate.org"
              className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <div>
            <label htmlFor="rg-login-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <input
              id="rg-login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter RBAC account password"
              className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <GlassButton
            type="submit"
            variant="primary"
            className="w-full"
            isLoading={isLoading}
            loadingText="Authenticating..."
            icon={<KeyRound className="h-4 w-4" />}
          >
            Sign In to Control Plane
          </GlassButton>
        </form>

        <p className="mt-5 text-[11px] text-slate-400 leading-relaxed border-t border-slate-800/80 pt-4">
          Local dev bootstrap: run{" "}
          <code className="font-mono-tech text-teal-300">python backend/scripts/seed_users.py</code>{" "}
          to initialize RBAC roles without inventing drill metrics.
        </p>
      </GlassCard>
    </div>
  );
}
