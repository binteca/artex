"use client";

import { useEffect, useState } from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fingerprint, X } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import {
  dismissBiometricBanner,
  isBiometricBannerDismissed,
  isPlatformBiometricAvailable,
  isWebAuthnUserCancelled,
  registerDevicePasskey,
} from "@/lib/webauthn";

export function BiometricEnrollmentBanner() {
  const queryClient = useQueryClient();
  const [platformReady, setPlatformReady] = useState(false);
  const [dismissed, setDismissed] = useState(true);
  const [enrolling, setEnrolling] = useState(false);

  useEffect(() => {
    if (isBiometricBannerDismissed()) {
      setDismissed(true);
      return;
    }
    setDismissed(false);
    let cancelled = false;
    void isPlatformBiometricAvailable().then((ok) => {
      if (!cancelled) setPlatformReady(ok);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const statusQuery = useQuery({
    queryKey: queryKeys.passkeyStatus(),
    queryFn: api.passkeyStatus,
    enabled: platformReady && !dismissed,
    staleTime: 60_000,
    retry: false,
  });

  if (dismissed || !platformReady || !statusQuery.data?.enabled || statusQuery.data.has_passkeys) {
    return null;
  }

  async function handleEnroll() {
    setEnrolling(true);
    try {
      await registerDevicePasskey();
      toast.success(t("Biometric Auto-Login enabled for this device"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeyStatus() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeys() }),
      ]);
    } catch (err) {
      if (!isWebAuthnUserCancelled(err)) {
        const msg = err instanceof Error ? err.message : String(err);
        toast.error(t("Passkey registration failed: {error}", { error: msg }));
      }
    } finally {
      setEnrolling(false);
    }
  }

  function handleDismiss() {
    dismissBiometricBanner();
    setDismissed(true);
  }

  return (
    <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b bg-primary/5 px-4 py-1.5 text-xs">
      <div className="flex min-w-0 items-center gap-2 text-foreground">
        <Fingerprint className="size-4 shrink-0 text-primary" />
        <span className="min-w-0">{t("Enable Biometric Auto-Login for instant Touch ID / Face ID sign-in.")}</span>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button"
          size="sm"
          className="min-h-11 sm:min-h-7"
          disabled={enrolling}
          onClick={() => void handleEnroll()}
        >
          {enrolling ? t("Enabling…") : t("Enable Biometric Auto-Login")}
        </Button>
        <button
          type="button"
          aria-label={t("Dismiss biometric enrollment notice")}
          className="inline-flex min-h-11 min-w-11 items-center justify-center rounded-md text-muted-foreground hover:text-foreground sm:min-h-7 sm:min-w-7"
          onClick={handleDismiss}
        >
          <X className="size-3.5" />
        </button>
      </div>
    </div>
  );
}
