/**
 * Thin client for the SupplyGuard API. Requests go to same-origin /api/*, which the
 * Next.js server rewrites to the backend, so the session cookie is first-party and
 * the backend's Origin check sees this app's origin.
 */

export type FieldError = { field: string; message: string };

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fields: FieldError[] = [],
  ) {
    super(message);
  }
}

type Options = Omit<RequestInit, "body"> & { json?: unknown; body?: BodyInit };

export async function api<T>(path: string, { json, headers, ...init }: Options = {}): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    credentials: "same-origin",
    ...init,
    headers: {
      Accept: "application/json",
      ...(json !== undefined ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    body: json !== undefined ? JSON.stringify(json) : init.body,
  });

  if (response.status === 204) return undefined as T;

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    // Non-JSON (e.g. proxy error page) — handled below.
  }

  if (!response.ok) {
    const err = (payload as { error?: { code?: string; message?: string; fields?: FieldError[] } })
      ?.error;
    throw new ApiError(
      response.status,
      err?.code ?? String(response.status),
      err?.message ?? (response.status >= 500 ? "The server is unavailable" : "Request failed"),
      err?.fields ?? [],
    );
  }
  return payload as T;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.fields.length) return error.fields.map((f) => `${f.field}: ${f.message}`).join("; ");
    return error.message;
  }
  return "Something went wrong. Check your connection and try again.";
}
