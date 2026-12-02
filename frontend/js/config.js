/* Runtime configuration. Override with ?api=http://localhost:8000 in the URL. */
window.CG_CONFIG={
  // '' = same origin (when FastAPI serves this folder). Otherwise the backend URL.
  API_BASE:new URLSearchParams(location.search).get('api')||'',
  // Shared knowledge base. Resolves to /data/ both from FastAPI ("/") and from "python -m http.server" at the repo root ("/frontend/").
  DATA_BASE:'../data/'
};
