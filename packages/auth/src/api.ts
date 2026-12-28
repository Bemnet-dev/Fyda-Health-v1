import type { AuthTokenResponse } from './session'

export const GENERIC_LOGIN_ERROR =
  'Sign-in failed. Check your details and try again.'

export interface LoginChallenge {
  challengeId: string
  expiresAt: string
}

export class AuthRequestError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'AuthRequestError'
    this.status = status
  }
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const payload = (await response.json().catch(() => null)) as {
    title?: string
    detail?: string
  } | null

  if (!response.ok) {
    throw new AuthRequestError(
      payload?.detail ??
        payload?.title ??
        `The request failed with status ${response.status}.`,
      response.status,
    )
  }

  return payload as T
}

export function loginWithPassword(phoneNumber: string, password: string) {
  return postJson<LoginChallenge>('/api/v1/auth/staff/login', {
    phoneNumber: phoneNumber.trim(),
    password,
  })
}

export function submitLoginCode(challengeId: string, code: string) {
  return postJson<AuthTokenResponse>('/api/v1/auth/staff/mfa', {
    challengeId,
    code,
  })
}

export function refreshTokens(refreshToken: string) {
  return postJson<AuthTokenResponse>('/api/v1/auth/staff/refresh', {
    refreshToken,
  })
}

export function loginPatientWithFaydaId(faydaId: string) {
  return postJson<LoginChallenge | null>('/api/v1/auth/patient/login', {
    faydaId: faydaId.trim(),
  })
}

export function submitPatientLoginCode(challengeId: string, code: string) {
  return postJson<AuthTokenResponse>('/api/v1/auth/patient/login/verify', {
    challengeId,
    code,
  })
}
