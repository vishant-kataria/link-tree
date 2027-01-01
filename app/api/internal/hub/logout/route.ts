import { hubErrorResponse, NO_STORE_HEADERS, verifyHubLogoutRequest } from '@/lib/hub-auth';
import { hubStorage, isHubDatabaseConfigured } from '@/lib/hub-storage';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: Request): Promise<Response> {
  let payload;
  try {
    payload = await verifyHubLogoutRequest(req);
  } catch (err) {
    return hubErrorResponse(err);
  }

  if (!isHubDatabaseConfigured()) {
    return Response.json(
      { error: 'Link Tree database is unavailable.', code: 'DATABASE_UNAVAILABLE' },
      { status: 503, headers: NO_STORE_HEADERS },
    );
  }

  try {
    const revokedCount = await hubStorage.revokeLinkedSessions({
      sessionId: payload.sessionId,
      sessionEpoch: payload.sessionEpoch,
      all: payload.all,
    });
    return Response.json(
      { ok: true, revokedCount },
      { headers: NO_STORE_HEADERS },
    );
  } catch {
    return Response.json(
      { error: 'Failed to revoke Hub-linked sessions.', code: 'DATABASE_UNAVAILABLE' },
      { status: 503, headers: NO_STORE_HEADERS },
    );
  }
}
