"use client";

import { useEffect, useState } from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FingerprintIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import {
  defaultDeviceLabel,
  isPlatformBiometricAvailable,
  isWebAuthnUserCancelled,
  registerDevicePasskey,
} from "@/lib/webauthn";

function formatTimestamp(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(intlLocale, { dateStyle: "medium", timeStyle: "short" });
}

export function PasskeysCard() {
  const queryClient = useQueryClient();
  const [label, setLabel] = useState("");
  const [placeholder, setPlaceholder] = useState("macOS · Chrome");
  const [platformReady, setPlatformReady] = useState<boolean | null>(null);
  const [registering, setRegistering] = useState(false);

  useEffect(() => {
    setPlaceholder(defaultDeviceLabel());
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
    retry: false,
  });

  const passkeysQuery = useQuery({
    queryKey: queryKeys.passkeys(),
    queryFn: api.passkeys,
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.deletePasskey(id),
    onSuccess: async () => {
      toast.success(t("Passkey removed"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeys() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeyStatus() }),
      ]);
    },
    onError: (err) => {
      toast.error(t("Failed to remove passkey: {error}", { error: (err as Error).message }));
    },
  });

  async function handleRegister() {
    setRegistering(true);
    try {
      await registerDevicePasskey(label.trim() || undefined);
      setLabel("");
      toast.success(t("Passkey registered for this device"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeys() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.passkeyStatus() }),
      ]);
    } catch (err) {
      if (!isWebAuthnUserCancelled(err)) {
        const msg = err instanceof Error ? err.message : String(err);
        toast.error(t("Passkey registration failed: {error}", { error: msg }));
      }
    } finally {
      setRegistering(false);
    }
  }

  const rpId = statusQuery.data?.rp_id ?? (typeof window !== "undefined" ? window.location.hostname : "artex.int");
  const items = passkeysQuery.data ?? [];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <FingerprintIcon className="size-4 shrink-0" />
          {t("Biometric Passkeys")}
        </CardTitle>
        <CardDescription>
          {t(
            "Use Touch ID, Face ID, or Windows Hello for automatic sign-in on this host ({rpId}). Passkeys are bound to this domain and require device owner verification.",
            { rpId },
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <Label htmlFor="passkey-label" className="text-sm font-normal text-muted-foreground">
              {t("Device label")}
            </Label>
            <Input
              id="passkey-label"
              autoComplete="off"
              placeholder={placeholder}
              value={label}
              disabled={registering || platformReady === false}
              onChange={(e) => setLabel(e.target.value)}
              className="h-11 sm:h-9"
            />
          </div>
          <Button
            type="button"
            className="min-h-11 shrink-0 sm:min-h-9"
            disabled={registering || platformReady === false}
            onClick={() => void handleRegister()}
          >
            <FingerprintIcon className="size-4 shrink-0" />
            {registering ? t("Registering…") : t("Register this device")}
          </Button>
        </div>

        {platformReady === false && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
            {t(
              "Platform biometrics are unavailable in this browser or context (HTTPS or localhost with Touch ID, Face ID, or Windows Hello is required).",
            )}
          </p>
        )}

        {passkeysQuery.isError && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load passkeys: {error}", { error: passkeysQuery.error.message })}
          </p>
        )}

        {items.length > 0 ? (
          <div className="flex flex-col gap-2">
            {items.map((pk) => {
              const revoking = revokeMutation.isPending && revokeMutation.variables === pk.id;
              return (
                <div
                  key={pk.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/20 px-3 py-2.5"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate font-medium text-sm" title={pk.label}>
                        {pk.label || pk.rp_id}
                      </span>
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {pk.rp_id}
                      </Badge>
                    </div>
                    <p className="text-muted-foreground text-xs">
                      {t("Created {date}", { date: formatTimestamp(pk.created_at) })}
                      {" · "}
                      {pk.last_used_at
                        ? t("Last used {date}", { date: formatTimestamp(pk.last_used_at) })
                        : t("Never used")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="min-h-11 shrink-0 text-destructive hover:text-destructive sm:min-h-8"
                    disabled={revokeMutation.isPending}
                    onClick={() => revokeMutation.mutate(pk.id)}
                  >
                    <Trash2Icon className="size-3.5 shrink-0" />
                    {revoking ? t("Revoking…") : t("Revoke")}
                  </Button>
                </div>
              );
            })}
          </div>
        ) : (
          !passkeysQuery.isLoading && (
            <p className="text-muted-foreground text-sm">
              {t("No passkeys registered yet. Register this device to enable automatic biometric sign-in.")}
            </p>
          )
        )}
      </CardContent>
    </Card>
  );
}
