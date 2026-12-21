import { api } from "@/lib/api";
import type { PasskeyItem, PasskeyLoginVerifyResponse } from "@/lib/types";

export const SKIP_AUTO_BIOMETRIC_KEY = "artex_skip_auto_biometric";
export const BIOMETRIC_BANNER_DISMISSED_KEY = "artex_biometric_banner_dismissed";

export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const bin = atob(padded);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials &&
    typeof navigator.credentials.get === "function" &&
    typeof navigator.credentials.create === "function"
  );
}

export async function isPlatformBiometricAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false;
  if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== "function") {
    return false;
  }
  try {
    return await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

export function shouldSkipAutoBiometric(): boolean {
  try {
    return typeof sessionStorage !== "undefined" && sessionStorage.getItem(SKIP_AUTO_BIOMETRIC_KEY) === "1";
  } catch {
    return false;
  }
}

export function setSkipAutoBiometric(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.setItem(SKIP_AUTO_BIOMETRIC_KEY, "1");
    }
  } catch {
    // Ignore storage restriction.
  }
}

export function clearSkipAutoBiometric(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(SKIP_AUTO_BIOMETRIC_KEY);
    }
  } catch {
    // Ignore storage restriction.
  }
}

export function isBiometricBannerDismissed(): boolean {
  try {
    return typeof sessionStorage !== "undefined" && sessionStorage.getItem(BIOMETRIC_BANNER_DISMISSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function dismissBiometricBanner(): void {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.setItem(BIOMETRIC_BANNER_DISMISSED_KEY, "1");
    }
  } catch {
    // Ignore storage restriction.
  }
}

export function isWebAuthnUserCancelled(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = "name" in err ? String((err as { name?: unknown }).name) : "";
  return name === "NotAllowedError" || name === "AbortError";
}

export function defaultDeviceLabel(): string {
  if (typeof navigator === "undefined") return "This device";
  const ua = navigator.userAgent.toLowerCase();
  const os = ua.includes("iphone")
    ? "iPhone"
    : ua.includes("ipad")
      ? "iPad"
      : ua.includes("macintosh") || ua.includes("mac os")
        ? "macOS"
        : ua.includes("windows")
          ? "Windows"
          : ua.includes("android")
            ? "Android"
            : ua.includes("linux")
              ? "Linux"
              : "Device";

  const browser = ua.includes("edg/")
    ? "Edge"
    : ua.includes("chrome/") && !ua.includes("chromium")
      ? "Chrome"
      : ua.includes("firefox/")
        ? "Firefox"
        : ua.includes("safari/") && !ua.includes("chrome/")
          ? "Safari"
          : "";

  return browser ? `${os} · ${browser}` : `${os} Passkey`;
}

export async function signInWithPasskey(): Promise<PasskeyLoginVerifyResponse> {
  const opts = await api.passkeyLoginOptions();
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToBytes(opts.publicKey.challenge),
      rpId: opts.publicKey.rpId,
      timeout: opts.publicKey.timeout,
      userVerification: opts.publicKey.userVerification,
      allowCredentials: opts.publicKey.allowCredentials.map((c) => ({
        type: "public-key",
        id: base64UrlToBytes(c.id),
        ...(c.transports?.length ? { transports: c.transports as AuthenticatorTransport[] } : {}),
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Biometric prompt did not return a credential");
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  const verified = await api.passkeyLoginVerify({
    challenge_id: opts.challenge_id,
    id: cred.id,
    rawId: bytesToBase64Url(cred.rawId),
    type: "public-key",
    response: {
      clientDataJSON: bytesToBase64Url(resp.clientDataJSON),
      authenticatorData: bytesToBase64Url(resp.authenticatorData),
      signature: bytesToBase64Url(resp.signature),
      ...(resp.userHandle ? { userHandle: bytesToBase64Url(resp.userHandle) } : {}),
    },
  });
  clearSkipAutoBiometric();
  return verified;
}

export async function registerDevicePasskey(label?: string): Promise<PasskeyItem> {
  const trimmedLabel = label?.trim() || defaultDeviceLabel();
  const opts = await api.passkeyRegisterOptions(trimmedLabel);
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToBytes(opts.publicKey.challenge),
      rp: opts.publicKey.rp,
      user: {
        id: base64UrlToBytes(opts.publicKey.user.id),
        name: opts.publicKey.user.name,
        displayName: opts.publicKey.user.displayName,
      },
      pubKeyCredParams: opts.publicKey.pubKeyCredParams,
      timeout: opts.publicKey.timeout,
      attestation: opts.publicKey.attestation,
      authenticatorSelection: opts.publicKey.authenticatorSelection,
      excludeCredentials: opts.publicKey.excludeCredentials.map((c) => ({
        type: "public-key",
        id: base64UrlToBytes(c.id),
        ...(c.transports?.length ? { transports: c.transports as AuthenticatorTransport[] } : {}),
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Biometric enrollment did not return a credential");
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === "function" ? resp.getTransports() : undefined;
  const spki = typeof resp.getPublicKey === "function" ? resp.getPublicKey() : null;
  const alg = typeof resp.getPublicKeyAlgorithm === "function" ? resp.getPublicKeyAlgorithm() : undefined;

  return api.passkeyRegisterVerify({
    challenge_id: opts.challenge_id,
    label: trimmedLabel,
    id: cred.id,
    rawId: bytesToBase64Url(cred.rawId),
    type: "public-key",
    response: {
      clientDataJSON: bytesToBase64Url(resp.clientDataJSON),
      attestationObject: bytesToBase64Url(resp.attestationObject),
      ...(transports?.length ? { transports } : {}),
      ...(spki ? { publicKey: bytesToBase64Url(spki) } : {}),
      ...(typeof alg === "number" ? { publicKeyAlgorithm: alg } : {}),
    },
  });
}
