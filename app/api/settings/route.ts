import { authorized, sameOrigin, missingDatabase } from '@/lib/server';
import { defaults } from '@/lib/config';
import { storage } from '@/lib/storage';
import { parseAndPrepareProfileUpdate } from '@/lib/profile-validation';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  if (missingDatabase()) {
    return Response.json(defaults, { headers: { 'Cache-Control': 'no-store' } });
  }
  return Response.json(await storage.profile(), { headers: { 'Cache-Control': 'no-store' } });
}

export async function PUT(req: Request) {
  if (!sameOrigin(req) || !(await authorized(req))) {
    return Response.json({ error: 'Please sign in again.' }, { status: 401 });
  }
  const fail = (error: string) => Response.json({ error }, { status: 400 });
  const prepared = parseAndPrepareProfileUpdate(await req.text());
  if (!prepared.ok) {
    return fail(prepared.error);
  }
  const saved = await storage.saveProfile(prepared.value, prepared.uploads);
  if (!saved) {
    return fail('A wallpaper was removed elsewhere. Refresh and try again.');
  }
  return Response.json({ ok: true, gallery: prepared.gallery });
}
