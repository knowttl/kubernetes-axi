import { Failure } from './errors.js';

export function classifyRoute(method: string, path: string): { effect: 'read' | 'clusterWrite' | 'execution' | 'connection' | 'credentials'; resource: string | undefined } {
  const queryStart = path.indexOf('?');
  const pathname = queryStart < 0 ? path : path.slice(0, queryStart);
  if (!pathname.startsWith('/') || path.includes('#') || /\.\.|(?:^|\/)\.(?:\/|$)|\/\/|[%\\]/.test(pathname)) throw new Failure('EFFECT_UNCLASSIFIED', 'Use an unambiguous absolute Kubernetes API route.');
  if (queryStart >= 0 && /;|%(?![0-9a-f]{2})/i.test(path.slice(queryStart + 1))) throw new Failure('EFFECT_UNCLASSIFIED', 'Use ampersands between query parameters and valid percent escapes in the raw route query.');
  const url = new URL(path, 'http://local');
  const api = /^\/(?:api\/v[0-9]+|apis\/[a-z0-9.-]+\/[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)(?:\/(.*))?$/.exec(url.pathname);
  const readMethod = ['GET', 'HEAD'].includes(method);
  if (!readMethod && !api?.[1]) throw new Failure('EFFECT_UNCLASSIFIED', 'Raw writes require a versioned Kubernetes resource API route.');
  const segments = api?.[1]?.split('/') ?? [];
  // Namespace-scoped objects add a namespace selector before resource/name/subresource.
  const namespaced = segments[0] === 'namespaces' && (segments.length >= 4 || segments.length === 3 && !['status', 'finalize'].includes(segments[2]!));
  const resourcePath = namespaced ? segments.slice(2) : segments;
  const [resource, , subresource] = resourcePath;
  if (['proxy', 'portforward'].includes(subresource ?? '') || segments[0] === 'proxy' && segments.length > 1) return { effect: 'connection', resource };
  if (['exec', 'attach'].includes(subresource ?? '')) return { effect: 'execution', resource };
  if (subresource === 'token') return { effect: 'credentials', resource };
  if (['watch', 'follow'].some(name => url.searchParams.has(name) && !/^(false|0)$/i.test(url.searchParams.get(name)!)) || segments[0] === 'watch' && segments.length > 1) return { effect: 'connection', resource };
  if (!readMethod) return { effect: 'clusterWrite', resource };
  if (/^\/(?:version|api|apis)$/.test(url.pathname) || api && segments.every(segment => /^[a-z0-9.-]+$/.test(segment)) &&
    (resourcePath.length <= 2 || resourcePath.length === 3 && ['log', 'status', 'scale'].includes(subresource!) || segments[0] === 'namespaces' && segments.length === 3)) return { effect: 'read', resource };
  throw new Failure('EFFECT_UNCLASSIFIED', 'The raw route has no reviewed effect classification.');
}
