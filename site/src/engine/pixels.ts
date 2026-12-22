import { type PixelRect, type Rgba, fillRect, packRgba, pixelWords } from './engine'

export type { Rgba }

/** Canary bytes from tests/redact_suite.rs. */
export const CANARY_RGBA: Rgba = [0xde, 0xad, 0xbe, 0xef]

export function paintRect(frame: Uint8ClampedArray, frameWidth: number, rect: PixelRect, color: Rgba): void {
  fillRect(pixelWords(frame), frameWidth, rect, packRgba(color))
}

export function countColor(frame: Uint8ClampedArray, color: Rgba): number {
  const word = packRgba(color)
  const words = pixelWords(frame)
  let count = 0
  // Indexed rather than for-of: this visits up to 13 million pixels on every drag frame.
  for (let i = 0; i < words.length; i++) if (words[i] === word) count++
  return count
}
