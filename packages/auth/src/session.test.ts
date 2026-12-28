import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearAuthSession,
  getAuthSession,
  getSignOutReason,
  onAuthSessionCleared,
  refreshAuthSession,
  restoreAuthSession,
  saveAuthSession,
  type AuthSessionInput,
} from './session'

function base64Url(value: string) {
  return btoa(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

function makeToken(payload: Record<string, unknown>) {
  return `${base64Url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${base64Url(
    JSON.stringify(payload),
  )}.signature`
}

const futureExp = Math.floor(Date.parse('2030-01-01T00:00:00.000Z') / 1000)

function makeSession(overrides: Partial<AuthSessionInput> = {}): AuthSessionInput {
  return {
    accessToken: makeToken({
      sub: 'user-1',
      name: 'Pharmacist Meron Bekele',
      role: 'Pharmacist',
      facility_id: 'facility-1',
      facility_name: 'Fyda Health Central',
      facility_type: 'Hospital',
      exp: futureExp,
    }),
    refreshToken: 'refresh-token',
    tokenType: 'Bearer',
    expiresAt: '2030-01-01T00:00:00.000Z',
    role: 'Pharmacist',
    facilityId: 'facility-1',
    facilityName: 'Fyda Health Central',
    facilityType: 'Hospital',
    fullName: 'Pharmacist Meron Bekele',
    phoneNumber: '0911000004',
    ...overrides,
  }
}

function jsonResponse(body: unknown, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response
}

describe('auth session', () => {
  beforeEach(() => {
    sessionStorage.clear()
    localStorage.clear()
    clearAuthSession('expired')
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('derives role and facilityType from the access token, not the response fields', () => {
    saveAuthSession(
      makeSession({
        accessToken: makeToken({
          role: 'Doctor',
          facility_type: 'Clinic',
          facility_id: 'facility-2',
          facility_name: 'Fyda Bole',
          exp: futureExp,
        }),
        role: 'Admin',
        facilityType: 'Pharmacy',
        facilityId: 'facility-1',
        facilityName: 'Fyda Health Central',
      }),
    )

    const session = getAuthSession()
    expect(session?.role).toBe('Doctor')
    expect(session?.roles).toEqual(['Doctor'])
    expect(session?.facilityType).toBe('Clinic')
    expect(session?.facilityId).toBe('facility-2')
    expect(session?.facilityName).toBe('Fyda Bole')
    expect(session?.expiresAt).toBe('2030-01-01T00:00:00.000Z')
  })

  it('supports multi-role token claims and missing facilityType', () => {
    saveAuthSession(
      makeSession({
        accessToken: makeToken({
          role: ['Doctor', 'LabTechnician'],
          exp: futureExp,
        }),
      }),
    )

    expect(getAuthSession()?.role).toBe('Doctor')
    expect(getAuthSession()?.roles).toEqual(['Doctor', 'LabTechnician'])
    expect(getAuthSession()?.facilityType).toBeNull()
  })

  it('keeps tokens in memory only and never writes browser storage', () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem')

    saveAuthSession(makeSession())

    expect(getAuthSession()?.refreshToken).toBe('refresh-token')
    expect(sessionStorage.length).toBe(0)
    expect(localStorage.length).toBe(0)
    expect(setItem).not.toHaveBeenCalled()
  })

  it('notifies listeners and clears memory on sign out', () => {
    const listener = vi.fn()
    const unsubscribe = onAuthSessionCleared(listener)
    saveAuthSession(makeSession())

    clearAuthSession('manual')

    expect(getAuthSession()).toBeNull()
    expect(getSignOutReason()).toBe('manual')
    expect(sessionStorage.length).toBe(0)
    expect(localStorage.length).toBe(0)
    expect(listener).toHaveBeenCalledWith('manual')
    unsubscribe()
  })

  it('refreshes using the in-memory refresh token', async () => {
    saveAuthSession(makeSession())
    const refreshed = makeSession({
      accessToken: makeToken({
        role: 'Doctor',
        facility_type: 'Hospital',
        exp: futureExp,
      }),
      refreshToken: 'refresh-token-2',
      role: 'Doctor',
      facilityType: 'Hospital',
    })
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(refreshed))
    vi.stubGlobal('fetch', fetchMock)

    const next = await refreshAuthSession()

    expect(next.role).toBe('Doctor')
    expect(next.refreshToken).toBe('refresh-token-2')
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/staff/refresh',
      expect.objectContaining({ method: 'POST' }),
    )
    expect(sessionStorage.length).toBe(0)
  })

  it('clears the session when the refresh token is rejected', async () => {
    saveAuthSession(makeSession({ refreshToken: 'expired-token' }))
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          { detail: 'The refresh token is invalid or expired.' },
          401,
        ),
      ),
    )

    await expect(refreshAuthSession()).rejects.toThrow(
      'The refresh token is invalid or expired.',
    )
    expect(getAuthSession()).toBeNull()
    expect(getSignOutReason()).toBe('expired')
    expect(sessionStorage.length).toBe(0)
  })

  it('does not restore after a reload because no storage exists', async () => {
    expect(await restoreAuthSession()).toBeNull()
  })

  it('treats an expired in-memory session as signed out', async () => {
    saveAuthSession(
      makeSession({
        accessToken: makeToken({
          role: 'Doctor',
          exp: Math.floor(Date.parse('2020-01-01T00:00:00.000Z') / 1000),
        }),
        expiresAt: '2020-01-01T00:00:00.000Z',
      }),
    )

    expect(await restoreAuthSession()).toBeNull()
    expect(getAuthSession()).toBeNull()
    expect(getSignOutReason()).toBe('expired')
  })
})
