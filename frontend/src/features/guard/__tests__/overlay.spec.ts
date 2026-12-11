import { describe, expect, it } from 'vitest'
import { lockBodyScroll } from '../overlay'
describe('Nested governance overlays', () => {
  it.each([true, false])('restores original scroll after unmounting nested overlays, parent first: %s', parentFirst => {
    document.body.style.overflow = 'auto'
    const parent = lockBodyScroll(), child = lockBodyScroll()
    expect(document.body.style.overflow).toBe('hidden')
    const [first, last] = parentFirst ? [parent, child] : [child, parent]
    first(); first()
    expect(document.body.style.overflow).toBe('hidden')
    last(); last()
    expect(document.body.style.overflow).toBe('auto')
    document.body.style.overflow = ''
  })
})
