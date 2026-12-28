import { useSyncExternalStore } from 'react'
import { AuthRequestError, refreshTokens } from './api'
import { isSessionExpired, type FacilityType, type Role } from './roles'
import { decodeAccessToken } from './token'

export interface AuthTokenResponse {
  accessToken: string | null
  tokenType?: string | null
  expiresAt: string
  role?: string | null
  facilityId?: string | null
  facilityName?: string | null
  facilityType?: string | null
  fullName?: string | null
  phoneNumber?: string | null
  refreshToken?: string | null
  refreshTokenExpiresAt?: string | null
}

export interface AuthSession {
  accessToken: string
  refreshToken?: string | null
  tokenType: string
  expiresAt: string
  role: Role | null
  roles: Role[]
  facilityType: FacilityType | null
  facilityId?: string | null
  facilityName?: string
  fullName?: string
  phoneNumber?: string
}

export interface AuthSessionInput extends AuthTokenResponse {
  accessToken: string | null
}

export type SignOutReason = 'required' | 'expired' | 'idle' | 'manual'
export type AuthClearedListener = (reason: SignOutReason) => void

let session: AuthSession | null = null
let refreshPromise: Promise<AuthSession> | null = null
let signOutReason: SignOutReason = 'expired'
const listeners = new Set<() => void>()
const clearedListeners = new Set<AuthClearedListener>()

function emit() {
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function getSnapshot() {
  return session
}

export function normalizeAuthSession(next: AuthSessionInput): AuthSession {
  const accessToken = next.accessToken ?? ''
  const claims = decodeAccessToken(accessToken)

  return {
    accessToken,
    refreshToken: next.refreshToken ?? undefined,
    tokenType: next.tokenType ?? 'Bearer',
    expiresAt: claims.expiresAt ?? next.expiresAt,
    role: claims.role,
    roles: claims.roles,
    facilityType: claims.facilityType,
    facilityId: claims.facilityId ?? next.facilityId ?? null,
    facilityName: claims.facilityName ?? next.facilityName ?? undefined,
    fullName: next.fullName ?? claims.fullName ?? undefined,
    phoneNumber: next.phoneNumber ?? undefined,
  }
}

export function useAuthSession() {
  return useSyncExternalStore(subscribe, getSnapshot, () => null)
}

export function getAuthSession() {
  return session
}

export function getSignOutReason() {
  return signOutReason
}

export function onAuthSessionCleared(listener: AuthClearedListener) {
  clearedListeners.add(listener)
  return () => {
    clearedListeners.delete(listener)
  }
}

export function saveAuthSession(next: AuthSessionInput) {
  session = normalizeAuthSession(next)
  signOutReason = 'expired'
  emit()
  return session
}

export function clearAuthSession(reason: SignOutReason = 'expired') {
  session = null
  signOutReason = reason
  emit()
  for (const listener of clearedListeners) listener(reason)
}

export function refreshAuthSession(): Promise<AuthSession> {
  if (refreshPromise) return refreshPromise

  const refreshToken = session?.refreshToken
  if (!refreshToken) {
    return Promise.reject(
      new Error('This session cannot be refreshed. Sign in again.'),
    )
  }

  refreshPromise = (async () => {
    try {
      const refreshed = await refreshTokens(refreshToken)
      return saveAuthSession({
        ...refreshed,
        facilityId: refreshed.facilityId ?? session?.facilityId,
        facilityName: refreshed.facilityName ?? session?.facilityName,
      })
    } catch (cause) {
      if (cause instanceof AuthRequestError && cause.status === 401) {
        clearAuthSession('expired')
      }
      throw cause
    } finally {
      refreshPromise = null
    }
  })()

  return refreshPromise
}

export async function restoreAuthSession(): Promise<AuthSession | null> {
  if (!session) return null
  if (isSessionExpired(session)) {
    clearAuthSession('expired')
    return null
  }
  return session
}
