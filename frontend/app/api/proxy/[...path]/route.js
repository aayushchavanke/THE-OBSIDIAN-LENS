const defaultBackendUrl = "http://127.0.0.1:5000";

function getBackendBaseUrl() {
  const configured = process.env.BACKEND_INTERNAL_URL || defaultBackendUrl;
  return configured.startsWith("http://") || configured.startsWith("https://")
    ? configured.replace(/\/$/, "")
    : `http://${configured.replace(/\/$/, "")}`;
}

async function proxy(request, { params }) {
  const path = Array.isArray(params.path) ? params.path.join("/") : "";
  const url = new URL(request.url);
  const target = `${getBackendBaseUrl()}/${path}${url.search}`;

  const headers = new Headers(request.headers);
  headers.delete("host");

  const init = {
    method: request.method,
    headers,
    redirect: "manual",
  };

  if (!["GET", "HEAD"].includes(request.method)) {
    init.body = await request.arrayBuffer();
  }

  const response = await fetch(target, init);
  const responseHeaders = new Headers(response.headers);
  responseHeaders.delete("content-encoding");
  responseHeaders.delete("content-length");

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: responseHeaders,
  });
}

export { proxy as GET, proxy as POST, proxy as PUT, proxy as DELETE, proxy as OPTIONS };
