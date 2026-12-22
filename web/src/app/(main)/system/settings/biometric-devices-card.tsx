"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SmartphoneIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

function formatTimestamp(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(intlLocale, { dateStyle: "medium", timeStyle: "short" });
}

function platformLabel(platform: string): string {
  switch (platform.toLowerCase()) {
    case "ios":
      return "iOS";
    case "macos":
      return "macOS";
    case "android":
      return "Android";
    case "desktop":
      return "Desktop";
    default:
      return platform;
  }
}

export function BiometricDevicesCard() {
  const queryClient = useQueryClient();

  const statusQuery = useQuery({
    queryKey: queryKeys.biometricStatus(),
    queryFn: api.biometricStatus,
    retry: false,
  });

  const devicesQuery = useQuery({
    queryKey: queryKeys.biometricDevices(),
    queryFn: api.biometricDevices,
  });

  const revokeMutation = useMutation({
    mutationFn: (deviceId: string) => api.revokeBiometricDevice(deviceId),
    onSuccess: async () => {
      toast.success(t("Biometric device revoked"));
      await queryClient.invalidateQueries({ queryKey: queryKeys.biometricDevices() });
    },
    onError: (err) => {
      toast.error(t("Failed to revoke biometric device: {error}", { error: (err as Error).message }));
    },
  });

  const rpId = statusQuery.data?.rp_id ?? (typeof window !== "undefined" ? window.location.hostname : "artex.int");
  const enabled = statusQuery.data?.enabled;
  const items = devicesQuery.data ?? [];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <SmartphoneIcon className="size-4 shrink-0" />
            {t("Native Biometric Devices")}
          </CardTitle>
          {enabled !== undefined && (
            <Badge variant={enabled ? "secondary" : "outline"} className="shrink-0 whitespace-nowrap text-[11px]">
              {enabled ? t("Active") : t("Disabled")}
            </Badge>
          )}
        </div>
        <CardDescription>
          {t(
            "Hardware-backed Face ID, Touch ID, and Android Biometric devices enrolled against this host ({rpId}). Revoking a device blocks further biometric sign-in until it re-enrolls.",
            { rpId },
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {enabled === false && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
            {t("Biometric device authentication is disabled on this server.")}
          </p>
        )}

        {devicesQuery.isError && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load biometric devices: {error}", { error: devicesQuery.error.message })}
          </p>
        )}

        {items.length > 0 ? (
          <div className="flex flex-col gap-2">
            {items.map((dev) => {
              const revoking = revokeMutation.isPending && revokeMutation.variables === dev.device_id;
              return (
                <div
                  key={dev.id || dev.device_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/20 px-3 py-2.5"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate font-medium text-sm" title={dev.device_label || dev.device_id}>
                        {dev.device_label || dev.device_id}
                      </span>
                      <Badge variant="secondary" className="shrink-0 whitespace-nowrap text-[11px]">
                        {platformLabel(dev.platform)}
                      </Badge>
                      <Badge variant="outline" className="shrink-0 whitespace-nowrap font-mono text-[11px]">
                        {dev.rp_id}
                      </Badge>
                    </div>
                    <p className="truncate font-mono text-muted-foreground text-[11px]" title={dev.device_id}>
                      {t("Device ID: {id}", { id: dev.device_id })}
                    </p>
                    <p className="text-muted-foreground text-xs">
                      {t("Created {date}", { date: formatTimestamp(dev.created_at) })}
                      {" · "}
                      {dev.last_used_at
                        ? t("Last used {date}", { date: formatTimestamp(dev.last_used_at) })
                        : t("Never used")}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="min-h-11 shrink-0 whitespace-nowrap text-destructive hover:text-destructive sm:min-h-8"
                    disabled={revokeMutation.isPending}
                    onClick={() => revokeMutation.mutate(dev.device_id)}
                  >
                    <Trash2Icon className="size-3.5 shrink-0" />
                    {revoking ? t("Revoking…") : t("Revoke")}
                  </Button>
                </div>
              );
            })}
          </div>
        ) : (
          !devicesQuery.isLoading && (
            <p className="text-muted-foreground text-sm">
              {t(
                "No native biometric devices enrolled yet. Unlock once with Face ID, Touch ID, or Android Biometrics in the Artex app to enroll a device.",
              )}
            </p>
          )
        )}
      </CardContent>
    </Card>
  );
}
