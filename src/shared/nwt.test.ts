import { describe, expect, it } from 'vitest'
import { canSendNwtFile, type NwtPeer } from './nwt'

const base: NwtPeer = {
  uid: 'b'.repeat(32), ip: '192.0.2.1', name: '同事', group: '', client: 'nwt',
  online: false, seen: 1
}

describe('canSendNwtFile', () => {
  it('allows a known native contact even when the capability bit is missing', () => {
    expect(canSendNwtFile(base)).toBe(true)
  })

  it('allows an offline profile-miss contact (2425 name only)', () => {
    expect(canSendNwtFile({ ...base, online: false, profilePending: true, supportsFile: undefined })).toBe(true)
  })

  it('allows a contact whose profile decoded without a file bit (3045)', () => {
    expect(canSendNwtFile({ ...base, supportsFile: false })).toBe(true)
  })

  it('rejects groups, native-only placeholders and non-native peers', () => {
    expect(canSendNwtFile({ kind: 'group', id: 'g', name: '群', owner: 'o', members: [], state: 'joined', online: false, seen: 1 })).toBe(false)
    expect(canSendNwtFile({ ...base, nativeOnly: true })).toBe(false)
    expect(canSendNwtFile({ ...base, client: 'ipmsg' })).toBe(false)
    expect(canSendNwtFile({ ...base, uid: undefined })).toBe(false)
    expect(canSendNwtFile(undefined)).toBe(false)
  })
})
