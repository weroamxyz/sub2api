// The drawer and its confirmation can unmount in either order during navigation.
// Keep the original scroll state until the last overlay has released its lock.
let activeLocks = 0
let originalOverflow = ''
export function lockBodyScroll(): () => void {
  if (activeLocks++ === 0) {
    originalOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
  }
  let released = false
  return () => {
    if (released) return
    released = true
    if (--activeLocks === 0) document.body.style.overflow = originalOverflow
  }
}
