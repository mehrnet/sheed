//! Embedded web shell assets.

use super::*;

pub(super) const INDEX_HTML: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/app.js");
const STYLE_CSS: &str = include_str!("../../../web/dist/style.css");
const FAVICON_SVG: &str = include_str!("../../../web/public/favicon.svg");
const VAZIRMATN_400: &[u8] = include_bytes!("../../../web/public/fonts/vazirmatn-400.woff2");
const VAZIRMATN_500: &[u8] = include_bytes!("../../../web/public/fonts/vazirmatn-500.woff2");
const VAZIRMATN_600: &[u8] = include_bytes!("../../../web/public/fonts/vazirmatn-600.woff2");
const VAZIRMATN_700: &[u8] = include_bytes!("../../../web/public/fonts/vazirmatn-700.woff2");

pub(super) async fn index() -> Response {
    ([(header::CACHE_CONTROL, "no-cache")], Html(INDEX_HTML)).into_response()
}

pub(super) async fn app_js() -> Response {
    static_asset("application/javascript; charset=utf-8", APP_JS.as_bytes())
}

pub(super) async fn style_css() -> Response {
    static_asset("text/css; charset=utf-8", STYLE_CSS.as_bytes())
}

fn static_asset(content_type: &'static str, body: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG)
}

pub(super) async fn font(Path(name): Path<String>) -> Response {
    let bytes = match name.as_str() {
        "vazirmatn-400.woff2" => VAZIRMATN_400,
        "vazirmatn-500.woff2" => VAZIRMATN_500,
        "vazirmatn-600.woff2" => VAZIRMATN_600,
        "vazirmatn-700.woff2" => VAZIRMATN_700,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response()
}
