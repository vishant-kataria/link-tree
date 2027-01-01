import { currentConfig } from '@/lib/config';
import { hubErrorResponse, NO_STORE_HEADERS, verifyHubGrantRequest } from '@/lib/hub-auth';
import { hubStorage } from '@/lib/hub-storage';
import { parseAndPrepareProfileUpdate } from '@/lib/profile-validation';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: Request): Promise<Response> {
  try {
    await verifyHubGrantRequest(req, {
      requiredScope: 'links.read',
      consumeWrite: false,
    });
  } catch (err) {
    return hubErrorResponse(err);
  }

  try {
    const profile = await hubStorage.profile();
    return Response.json({ ok: true, profile }, { headers: NO_STORE_HEADERS });
  } catch {
    return Response.json(
      { error: 'Link Tree database request failed.', code: 'DATABASE_UNAVAILABLE' },
      { status: 503, headers: NO_STORE_HEADERS },
    );
  }
}

export async function PUT(req: Request): Promise<Response> {
  try {
    await verifyHubGrantRequest(req, {
      requiredScope: 'links.write',
      consumeWrite: true,
    });
  } catch (err) {
    return hubErrorResponse(err);
  }

  const raw = await req.text();
  const prepared = parseAndPrepareProfileUpdate(raw);
  if (!prepared.ok) {
    return Response.json(
      { error: prepared.error, code: 'VALIDATION_ERROR' },
      { status: 400, headers: NO_STORE_HEADERS },
    );
  }

  try {
    const saved = await hubStorage.saveProfile(prepared.value, prepared.uploads);
    if (!saved) {
      return Response.json(
        { error: 'A wallpaper was removed elsewhere. Refresh and try again.', code: 'STALE_WALLPAPER' },
        { status: 400, headers: NO_STORE_HEADERS },
      );
    }
    return Response.json(
      {
        ok: true,
        gallery: prepared.gallery,
        profile: currentConfig(prepared.value),
      },
      { headers: NO_STORE_HEADERS },
    );
  } catch {
    return Response.json(
      { error: 'Link Tree database write failed.', code: 'DATABASE_UNAVAILABLE' },
      { status: 503, headers: NO_STORE_HEADERS },
    );
  }
}
