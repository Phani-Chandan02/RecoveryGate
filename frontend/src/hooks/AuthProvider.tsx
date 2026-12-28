import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { authApi, getStoredToken, setStoredToken } from "../services/apiClient";
import type { UserResponse } from "../types/api";
import { AuthContext } from "./useAuth";

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<UserResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(() => Boolean(getStoredToken()));
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const existing = getStoredToken();
    if (!existing) {
      setIsLoading(false);
      return;
    }
    let active = true;
    authApi
      .me()
      .then((profile) => {
        if (active) {
          setUser(profile);
          setError(null);
        }
      })
      .catch(() => {
        setStoredToken(null);
        if (active) {
          setUser(null);
        }
      })
      .finally(() => {
        if (active) setIsLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      setIsLoading(true);
      setError(null);
      try {
        await authApi.login(email, password);
        const profile = await authApi.me();
        setUser(profile);
        await queryClient.invalidateQueries();
      } catch (err) {
        setStoredToken(null);
        setUser(null);
        const msg = err instanceof Error ? err.message : "Authentication failed";
        setError(msg);
        throw err;
      } finally {
        setIsLoading(false);
      }
    },
    [queryClient]
  );

  const logout = useCallback(() => {
    setStoredToken(null);
    setUser(null);
    setError(null);
    queryClient.clear();
  }, [queryClient]);

  const hasRole = useCallback(
    (...roles: string[]) => Boolean(user && roles.includes(user.role)),
    [user]
  );

  const value = useMemo(
    () => ({ user, isLoading, error, login, logout, hasRole }),
    [user, isLoading, error, login, logout, hasRole]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
