import type { NextConfig } from 'next';
import { basePath } from './lib/site-path';

const linksHostMatch = [{ type: 'host' as const, value: 'links.vishant.me' }];

const nextConfig: NextConfig = {
  basePath,
  async redirects() {
    return [
      {
        source: '/',
        destination: basePath,
        basePath: false,
        permanent: false,
        missing: linksHostMatch,
      },
    ];
  },
};
export default nextConfig;
