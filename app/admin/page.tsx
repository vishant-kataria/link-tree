import { redirect } from 'next/navigation';
import Experience from '@/components/experience';
import { getHubPublicOrigin, isHubTrustEnabled } from '@/lib/hub-auth';

export const dynamic = 'force-dynamic';

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
}) {
  const query = await searchParams;
  const forceNative = query.native === '1' || (Array.isArray(query.native) && query.native.includes('1'));

  if (!isHubTrustEnabled() || forceNative) {
    return <Experience admin />;
  }

  const hubOrigin = getHubPublicOrigin();
  if (!hubOrigin) {
    // Fail closed to native login fallback if Hub origin is misconfigured
    return <Experience admin />;
  }

  // Automatic fixed-target redirect to central Hub login (works for both vishant.me/link-tree/admin and links.vishant.me/admin)
  redirect(`${hubOrigin}/login?target=links`);
}
