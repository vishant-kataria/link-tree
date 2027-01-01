import { createHash } from 'node:crypto';
import { z } from 'zod';
import { originals, uploadId, type Gallery } from '@/lib/gallery';
import type { Config } from '@/lib/config';

const MAX_RAW_PAYLOAD_LENGTH = 4_200_000;

const urlSchema = z
  .string()
  .max(2048)
  .refine(
    (v) => !/[\x00-\x1f\x7f]/.test(v) && /^(https?:\/\/|mailto:)/i.test(v),
    'Use an https, http, or mailto link',
  );

export const profileUpdateSchema = z.object({
  gallery: z.object({
    fixedIndex: z.number().int().min(-1),
    items: z
      .array(
        z.object({
          name: z.string().trim().min(1, 'Give each wallpaper a name.').max(60),
          source: z.string(),
          chance: z.number().min(0).max(100),
        }),
      )
      .min(1)
      .max(24),
  }),
  name: z.string().min(1).max(60),
  handle: z.string().max(60),
  bio: z.string().max(500),
  tagline: z.string().max(200),
  avatar: z.union([
    z.literal(''),
    z.literal('/vishant-profile.jpeg'),
    z.string().url().refine((v) => v.startsWith('https://')),
  ]),
  accent: z.string().regex(/^#[0-9a-f]{6}$/i),
  theme: z.enum(['dusk', 'midnight', 'forest']),
  petals: z.boolean(),
  intensity: z.number().min(0).max(100),
  status: z.string().max(100),
  footer: z.string().max(200),
  links: z
    .array(
      z.object({
        id: z.string().max(100),
        title: z.string().min(1).max(100),
        subtitle: z.string().max(200),
        url: urlSchema,
        icon: z.enum([
          'sparkles',
          'instagram',
          'github',
          'music',
          'mail',
          'globe',
          'youtube',
          'heart',
          'linkedin',
          'chat',
          'coffee',
        ]),
        featured: z.boolean(),
        visible: z.boolean(),
      }),
    )
    .max(40),
});

export type PreparedProfileUpdate =
  | {
      ok: true;
      value: Config & { linksRevision: number; profileRevision: number };
      gallery: Gallery;
      uploads: Map<string, string>;
    }
  | {
      ok: false;
      error: string;
    };

export function parseAndPrepareProfileUpdate(raw: string): PreparedProfileUpdate {
  if (raw.length > MAX_RAW_PAYLOAD_LENGTH) {
    return { ok: false, error: 'Save fewer uploads at once.' };
  }

  let parsedJson: unknown = null;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    return { ok: false, error: 'Invalid profile JSON.' };
  }

  const result = profileUpdateSchema.safeParse(parsedJson);
  if (!result.success) {
    return { ok: false, error: result.error.issues[0]?.message || 'Invalid profile payload.' };
  }

  const { items, fixedIndex } = result.data.gallery;
  if (
    fixedIndex >= items.length ||
    Math.abs(items.reduce((n, i) => n + i.chance, 0) - 100) > 0.0001
  ) {
    return { ok: false, error: 'Check your wallpaper selection and percentages.' };
  }

  const uploads = new Map<string, string>();
  const normalizedItems = items.map((item) => ({ ...item }));

  for (const item of normalizedItems) {
    if (item.source.startsWith('data:image/webp;base64,')) {
      const bytes = Buffer.from(item.source.slice(23), 'base64');
      if (
        bytes.toString('ascii', 0, 4) !== 'RIFF' ||
        bytes.toString('ascii', 8, 12) !== 'WEBP' ||
        bytes.length < 30 ||
        bytes.readUInt32LE(4) !== bytes.length - 8
      ) {
        return { ok: false, error: 'Invalid WebP image.' };
      }
      item.source = 'upload-' + createHash('sha256').update(bytes).digest('hex');
      uploads.set(item.source, bytes.toString('base64'));
    } else if (!originals.some((o) => o.source === item.source) && !uploadId.test(item.source)) {
      return { ok: false, error: 'Unknown wallpaper.' };
    }
  }

  if (new Set(normalizedItems.map((i) => i.source)).size !== normalizedItems.length) {
    return { ok: false, error: 'Duplicate wallpaper. Choose a different image.' };
  }

  const gallery: Gallery = {
    items: normalizedItems,
    fixed: normalizedItems[fixedIndex]?.source ?? '',
  };

  return {
    ok: true,
    value: {
      ...result.data,
      gallery,
      linksRevision: 3,
      profileRevision: 3,
    },
    gallery,
    uploads,
  };
}
