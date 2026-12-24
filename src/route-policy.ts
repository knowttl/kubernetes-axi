import { Failure } from './errors.js';
import { hosted } from './hosted-run.js';

const nonResourceRead = /^\/(?:api|apis|version|openapi\/v2|openapi\/v3(?:\/[a-z0-9.-]+)*|(?:healthz|livez|readyz)(?:\/[a-z0-9.-]+)*|metrics(?:\/slis)?)$/;
const groupVersion = /^\/(?:api\/(v[0-9]+)|apis\/([a-z0-9](?:[-a-z0-9.]*[a-z0-9])?)(?:\/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?))?)(?:\/(.*))?$/;
const resourceName = /^[a-z][a-z0-9-]*$/;
// Object names never decide the effect, and RBAC names may use any unescaped path segment character except ';'.
const objectName = /^[-A-Za-z0-9._~!$&'()*+,=:@]+$/;
const restricted = new Map<string, 'connection' | 'execution' | 'credentials'>([['proxy', 'connection'], ['portforward', 'connection'], ['exec', 'execution'], ['attach', 'execution'], ['token', 'credentials']]);

interface Route { effect: 'read' | 'clusterWrite' | 'execution' | 'connection' | 'credentials'; resource: string | undefined; named?: true }

// The routes 0.1 allowed. A hosted run keeps them, so a new route here never reaches a role that did not have it.
function hostedRoute(readMethod: boolean, pathname: string, streaming: boolean): Route {
  const api = /^\/(?:api\/v[0-9]+|apis\/[a-z0-9.-]+\/[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)(?:\/(.*))?$/.exec(pathname);
  if (!readMethod && !api?.[1]) throw new Failure('EFFECT_UNCLASSIFIED', 'Raw writes require a versioned Kubernetes resource API route.');
  const segments = api?.[1]?.split('/') ?? [];
  const namespaced = segments[0] === 'namespaces' && (segments.length >= 4 || segments.length === 3 && !['status', 'finalize'].includes(segments[2]!));
  const resourcePath = namespaced ? segments.slice(2) : segments;
  const [resource, , subresource = ''] = resourcePath;
  // Some proxies cut a path parameter off, so only an object name may hold a semicolon.
  if (resourcePath.some((segment, index) => index !== 1 && segment.includes(';'))) throw new Failure('EFFECT_UNCLASSIFIED', 'Use an unambiguous absolute Kubernetes API route.');
  if (segments[0] === 'proxy' && segments.length > 1) return { effect: 'connection', resource };
  const restrictedEffect = restricted.get(subresource);
  if (restrictedEffect) return { effect: restrictedEffect, resource };
  if (streaming || segments[0] === 'watch' && segments.length > 1) return { effect: 'connection', resource };
  if (!readMethod) return { effect: 'clusterWrite', resource };
  if (/^\/(?:version|api|apis)$/.test(pathname) || api && segments.every(segment => /^[a-z0-9.-]+$/.test(segment)) &&
    (resourcePath.length <= 2 || resourcePath.length === 3 && ['log', 'status', 'scale'].includes(subresource) || segments[0] === 'namespaces' && segments.length === 3)) return { effect: 'read', resource };
  throw new Failure('EFFECT_UNCLASSIFIED', 'The raw route has no reviewed effect classification.');
}

export function classifyRoute(method: string, path: string): Route {
  // URL parsing strips control characters and trailing spaces, so they are refused before any shape check.
  // A hosted run still accepts white space in a selector, which kubectl encodes.
  if ((hosted() ? /[\x00-\x1f\x7f]/ : /[\s\x00-\x1f\x7f]/).test(path)) throw new Failure('EFFECT_UNCLASSIFIED', 'Remove white space and control characters from the raw route.');
  const queryStart = path.indexOf('?');
  const pathname = queryStart < 0 ? path : path.slice(0, queryStart);
  if (!pathname.startsWith('/') || path.includes('#') || /\.\.|(?:^|\/)\.(?:\/|$)|\/\/|[%\\]/.test(pathname) || !hosted() && pathname.includes(';')) throw new Failure('EFFECT_UNCLASSIFIED', 'Use an unambiguous absolute Kubernetes API route.');
  if (queryStart >= 0 && /;|%(?![0-9a-f]{2})/i.test(path.slice(queryStart + 1))) throw new Failure('EFFECT_UNCLASSIFIED', 'Use ampersands between query parameters and valid percent escapes in the raw route query.');
  const url = new URL(path, 'http://local');
  const readMethod = ['GET', 'HEAD'].includes(method);
  // The API server honours a streaming parameter when any value is true, so every value and spelling counts.
  const streaming = [...url.searchParams].some(([name, value]) => ['watch', 'follow'].includes(name.toLowerCase()) && !/^(false|0)$/i.test(value));
  if (hosted()) return hostedRoute(readMethod, url.pathname, streaming);
  if (nonResourceRead.test(url.pathname)) {
    if (!readMethod) throw new Failure('EFFECT_UNCLASSIFIED', 'Raw writes require a versioned Kubernetes resource API route.');
    return { effect: streaming ? 'connection' : 'read', resource: undefined };
  }
  const api = groupVersion.exec(url.pathname);
  if (!api || api[2] && !api[3]) {
    if (api && api[4] === undefined && readMethod) return { effect: streaming ? 'connection' : 'read', resource: undefined };
    if (!readMethod) throw new Failure('EFFECT_UNCLASSIFIED', 'Raw writes require a versioned Kubernetes resource API route.');
    throw new Failure('EFFECT_UNCLASSIFIED', 'Use a canonical /api/v<n> or /apis/<group>/<version> route, or a known API server path such as /version.');
  }
  if (!readMethod && !api[4]) throw new Failure('EFFECT_UNCLASSIFIED', 'Raw writes require a versioned Kubernetes resource API route.');
  const segments = api[4]?.split('/') ?? [];
  if (segments[0] === 'watch' || segments[0] === 'proxy') return { effect: 'connection', resource: undefined };
  // Namespace-scoped objects add a namespace selector before resource/name/subresource.
  const namespaced = segments[0] === 'namespaces' && (segments.length >= 4 || segments.length === 3 && !['status', 'finalize'].includes(segments[2]!));
  const resourcePath = namespaced ? segments.slice(2) : segments;
  const [resource, name, ...rest] = resourcePath;
  const restrictedEffect = rest.map(segment => restricted.get(segment)).find(Boolean);
  if (restrictedEffect) return { effect: restrictedEffect, resource };
  if (namespaced && !objectName.test(segments[1]!) || resource !== undefined && !resourceName.test(resource) || name !== undefined && !objectName.test(name) || rest.some(segment => !resourceName.test(segment))) {
    throw new Failure('EFFECT_UNCLASSIFIED', 'Use lower-case Kubernetes resource and subresource segments in the raw route.');
  }
  if (streaming) return { effect: 'connection', resource };
  // Only a write to one object names it. Every other write may reach a collection.
  if (!readMethod) return { effect: 'clusterWrite', resource, ...(name === undefined ? {} : { named: true as const }) };
  return { effect: 'read', resource };
}
