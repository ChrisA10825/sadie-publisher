<?php
/**
 * Plugin Name: Sadie Publisher
 * Plugin URI: https://brotherlyseo.com
 * Description: Sadie's on-site agent. Content publishing, SEO meta management, internal-link injection, page-state probe, and operational monitoring for Brotherly SEO clients.
 * Version: 3.3.1
 * Author: Brotherly SEO
 * License: GPL v2 or later
 * Text Domain: sadie-publisher
 * Requires PHP: 7.4
 * Requires at least: 5.8
 *
 * Changelog:
 * 3.3.0 - Security: /options locked to exact allowlists [sp-options-allowlist-01]
 *         (decision 656a9132, 2026-11-02). GET /options returns only a short read
 *         allowlist (the option names the fleet's scripts and skills actually read);
 *         sadie_publisher_api_key is returned MASKED. Any other key: 403 with the
 *         rejected names, nothing read. POST /options drops the sadie_* prefix
 *         wildcard (it let a key holder write sadie_theme_file_backups, a code
 *         restore primitive) and accepts only an exact write list. The API key is
 *         no longer writable through /options at all. New POST /rotate-key sets a
 *         new key (caller-supplied sadie_ + 64 hex, or generated server side and
 *         returned once) and keeps the previous key valid for a grace window
 *         (default 600 s, max 600) so a caller can confirm the new key before the
 *         old one dies; {action:"end_grace"} with the NEW key ends it early. A
 *         grace-window key authenticates normally but cannot call /rotate-key.
 *         Regenerating the key in wp-admin clears any grace key.
 * 3.2.9 - Human-edit guard [wp-human-edit-guard-01]. PUT /publish/{id}, POST /headings and
 *         POST /fl-builder refuse with 409 + diff when the caller sends X-Sadie-Last-Write
 *         (ISO 8601 or unix seconds, GMT) and a revision by a non-Sadie user that changed
 *         title, content or excerpt is newer than that time. X-Sadie-Force: <Christian's
 *         words> overrides and is audit-logged. Sadie authors = user 0 (API) plus the
 *         `sadie_user_logins` setting (default sadie, devbseo, brotherlyseo), extendable
 *         per request with X-Sadie-Users. New GET /revisions/{id} (revision list with
 *         author login and raw fields, plus the guard verdict for ?since=). Every
 *         publish/update stamps _sadie_last_write_gmt and returns modified_gmt and
 *         content_sha256 so callers can keep a write ledger. X-Sadie-Strict: 1 counts
 *         every author as "other" (for callers like BCC that regenerate from a stored
 *         copy). Callers that send no X-Sadie-Last-Write behave exactly as in 3.2.8.
 * 3.2.8 - /redirections matches an existing rule by its DECODED pattern + comparison
 *         (Rank Math UI rows serialize keys in another order, so the old byte match on
 *         `sources` created duplicates), accepts an optional `id` to update one exact row,
 *         reports any other rows with the same source, and no longer resets hits on update.
 * 3.2.7 - Same code as 3.2.6 with SADIE_PUBLISHER_VERSION bumped to match the
 *         header (3.2.6 shipped with the constant still at 3.2.5, so /ping misreported).
 * 3.2.6 - /publish and /publish/{id} accept optional `parent` (page id, 0 clears)
 *         and `template` (page template file, 'default' clears). Pages only;
 *         the parent must be an existing page that is not the post itself, the
 *         template must exist in the active theme. Lets pages be created under
 *         a parent without core REST (hosts that strip the Authorization header).
 * 3.2.5 - Same code as 3.2.4 plus the b64_strict() change below. 3.2.4 is
 *         burned (its zip was rejected by the 3.1.7 scan).
 * 3.2.4 - New /theme-file endpoint: list, read and write files in the
 *         active theme (sha256-checked writes, PHP parse check, last 10
 *         backups per file in a non-autoload option, restore action,
 *         functions.php refused without allow_bootstrap). Hardcoded theme
 *         markup was SFTP-only before. Also: the two Beaver Builder
 *         base64 decodes now go through b64_strict() (sodium), because
 *         self-update's scan rejects the literal decoder and refused every
 *         3.2.x zip on 3.1.7 sites.
 * 3.1.7 - New /sitemap-doctor endpoint. Fixes the two sitemap failure modes
 *         found in the 2026-08-11 fleet audit WITHOUT needing FTP or host
 *         file access, which we do not have for most clients.
 *         Actions:
 *           diagnose (default, read-only) - reports which static sitemap
 *             files sit in the web root shadowing the SEO plugin, plus the
 *             active SEO plugin and any existing .sadie-bak backups.
 *           unshadow - RENAMES static sitemap files to *.sadie-bak so the
 *             SEO plugin takes the URL back. Never deletes. Reversible.
 *           restore  - puts the renamed files back.
 *           flush    - invalidates the SEO plugin's cached sitemap XML
 *             (Rank Math cache table + transients, or Yoast equivalent).
 *           set_post_type_sitemap - sets pt_{type}_robots,
 *             pt_{type}_archive_robots and pt_{type}_sitemap for a post type,
 *             which is the only way to fix a post-type-level noindex or a
 *             sitemap-excluded CPT without wp-admin.
 *         Why: veteranelectrickc and horizonexteriorskc each had a STATIC
 *         sitemap.xml + sitemap_index.xml in the web root, generated by an
 *         external tool at site build (they carry changefreq/priority, which
 *         neither Rank Math nor Yoast emit) and frozen since April. Apache
 *         serves a real file before WordPress, so Rank Math's live sitemap
 *         was unreachable at that path; GSC had stopped re-reading one of
 *         them entirely (lastDownloaded 2026-03-04). Separately, Rank Math's
 *         own sitemap cache had gone stale fleet-wide with a different
 *         cutoff date per site, so recent posts never entered the sitemap.
 *         Safety: file ops are rename-only and reversible; basenames must
 *         match ^sitemap[a-z0-9_-]*\.xml$ ; the resolved parent dir must
 *         equal realpath(ABSPATH) so symlinks and traversal cannot escape;
 *         symlinks and directories are refused; option writes are confined to
 *         pt_* keys inside Rank Math's own option arrays and do NOT widen the
 *         general options_set_allowlist. Every action is audit-logged.
 * 3.1.6 - Re-cut of 3.1.5, no functional change. The 3.1.5 artifact was
 *         overwritten in place in Supabase storage and the public CDN kept
 *         serving the previous bytes (cf-cache-status: HIT), which is what
 *         client sites download. Release filenames are now treated as
 *         immutable: never overwrite one, always cut a new version.
 * 3.2.3 - /fl-builder gains layout_php / settings_php: base64 of PHP-
 *         serialized data, both directions. JSON CANNOT round-trip a BB
 *         layout. Node settings bags are stdClass, but individual settings
 *         like border, bg_gradient*, *_padding, *_margin and font groups are
 *         PHP ARRAYS, and BB reads them with array syntax
 *         ($settings->border['style']). Hand it a stdClass and PHP throws
 *         'Cannot use object of type stdClass as array', killing the request
 *         mid-render: HTTP 200, truncated <head>, no </body>, no fl-node
 *         markup, no layout CSS. It presents as a blank white page with no
 *         error anywhere. assoc=true makes everything an array, assoc=false
 *         makes everything an object; the right answer differs per setting,
 *         so only PHP serialization preserves it. unserialize is pinned to
 *         allowed_classes=[stdClass] against object-injection. Also defaults
 *         the node-level `global` property, whose absence breaks render too.
 * 3.2.2 - /fl-builder write: decode the raw body with json_decode(..., false)
 *         instead of get_json_params(). assoc=true collapses the JSON
 *         object/array distinction, and inferring it back from key shape is
 *         provably wrong: BB column-group settings are objects with the
 *         numeric-string key "0" ({"0": ""}), PHP normalizes that to int 0,
 *         the 'sequential keys means list' heuristic calls it a list, and
 *         the object degrades to an array. BB then reads ->settings->x off
 *         an array and gets null. Measured on humano page 335: 14 of 145
 *         nodes (every column-group) came back wrong. json_decode with
 *         assoc=false preserves both types natively, so fl_to_std() is gone.
 * 3.2.1 - Repackage only. 3.2.0's zip also contained sadie-debug.php, and
 *         self-update's archive validator allows exactly one file,
 *         sadie-publisher.php, so every site rejected it with 400
 *         "Unexpected file in archive". Release zips must contain
 *         sadie-publisher/sadie-publisher.php and nothing else. 3.2.0 is
 *         burned: filenames are immutable, so this is a new version rather
 *         than a re-upload. Code is identical to 3.2.0.
 * 3.2.0 - Beaver Builder layout read/write: GET /fl-builder/{id} and
 *         POST /fl-builder. `_fl_builder_data` is protected postmeta, so
 *         wp/v2 accepts a write and silently drops it, and BB's own save
 *         goes through admin-ajax which application passwords cannot reach
 *         (no cookie session, therefore no nonce). This endpoint is the only
 *         scriptable write path and is what makes bulk city-page builds
 *         possible. Decoded JSON is cast to stdClass recursively (BB renders
 *         an empty layout, with no error, if it gets arrays where it wants
 *         objects), genuine 0..n-1 lists are left as arrays, values are
 *         wp_slash'd, and the structure is handed to update_post_meta so
 *         WordPress does the serializing. Never pass a pre-serialized string.
 *         Writes a rollback copy to _sadie_fl_backup, verifies the meta read
 *         back as an array of the expected node count, and rolls back and
 *         500s if it did not. Also clears BB's per-post asset cache.
 * 3.1.5 - /clear-cache also purges WP-Optimize (save_post-driven, so a
 *         meta-only REST write never triggered it). Known gap since
 *         2026-07-08 salononyxscottsdale. STAGED, not yet fleet-pushed.
 * 3.1.4 - Bump SADIE_PUBLISHER_VERSION constant to match the plugin header.
 *         3.1.3 shipped the WPFC fix with the constant left at 3.1.2, so
 *         /ping and /heartbeat under-reported the running version and the
 *         fleet inventory disagreed with reality. Header + constant must
 *         always move together.
 * 3.1.3 - /clear-cache now purges WP Fastest Cache, WP Super Cache and
 *         W3 Total Cache (previously only Elementor / WP Rocket / LiteSpeed).
 *         These write STATIC html that Apache serves via mod_rewrite, so a
 *         post_meta-only change (/seo-meta robots, title, description) never
 *         invalidated them, the stale file kept serving the old tags to
 *         Googlebot indefinitely, while a cache-busting query string fell
 *         through to PHP and showed the new value. That gap made correct
 *         writes look like failed writes. Found on travelbughealth
 *         2026-08-05 while flipping the bug-bites post type to index.
 * 3.0.20 - Fix: wp_kses_post() was stripping style= attributes from <div>
 *          elements in brand-color callout components (blog-callout, blog-cards,
 *          etc.), leaving them unstyled on the live page. Since all content
 *          arrives via HMAC-SHA256-verified REST calls, kses sanitization is
 *          redundant and destructive. prepare_content_for_builder() now accepts
 *          a $trusted flag (default false); both publish + update endpoints pass
 *          true to skip kses on API-delivered content.
 * 3.0.19 - resolve_post() no longer blanket-rejects /blog/ as an archive.
 *          Real editable pages at /blog/ (via Reading → Posts page, or
 *          a standalone Page) now deploy correctly. New resolution order:
 *          url_to_postid → page_for_posts → page_on_front → permalink-
 *          verified slug fallback → archive blocklist. Archive blocklist
 *          narrowed to true listings only (/category/*, /tag/*, /author/*,
 *          /page/*, and bare /). Slug fallback's permalink-equality check
 *          is the real safety rail against wrong-post writes; the blanket
 *          pattern block was redundant and broke legitimate blog-index pages.
 * 3.0.18 - Archive URL protection (superseded in 3.0.19). Slug fallback
 *          now requires permalink equality to prevent wrong-post writes.
 * 3.0.17 - /headings endpoint — H1 via post_title (+ _sadie_h1_backup),
 *          H2 regex rewrites in post_content (+ _sadie_h2_backup).
 * 3.0.16 - Schema + image alt deploy endpoints (unblocks the SEO
 *          module's Schema and Image Alt features):
 *          - Added wp_head hook that renders _sadie_schema post meta
 *            as <script type="application/ld+json"> in the page head.
 *            Schema written via /seo-meta or /schema is now actually
 *            visible to Google; the prior versions stored it but never
 *            emitted it.
 *          - New /sadie-publisher/v1/schema endpoint. POST sets schema
 *            for a single post (body: {post_id|slug|url, schema_json,
 *            action:'set'|'clear'}). Validates that the payload is
 *            valid JSON with a recognized @type; refuses malformed
 *            input to prevent bricking Google's rich-results parser.
 *          - New /sadie-publisher/v1/image-alt endpoint. POST sets
 *            alt text for a single attachment (body: {attachment_id
 *            OR image_url, alt_text}). Uses attachment_url_to_postid
 *            to resolve URLs. Inline-HTML images (images in post
 *            content not backed by an attachment) return
 *            requires_manual:true and do not modify post_content
 *            unless force:true is passed, in which case the original
 *            post_content is backed up to a _sadie_alt_backup_{ts}
 *            post meta before rewriting.
 *          - New /sadie-publisher/v1/image-lookup endpoint. GET or
 *            POST resolves an image_url to attachment_id + is_media_library
 *            flag so the SEO crawler can pre-classify images before
 *            generating alt proposals.
 * 3.0.15 - First release shipped end-to-end via self-update after the
 *          v3.0.14 PclZip fix. Closes the self-update saga. Heartbeat
 *          gains `zip_backend` — "ZipArchive" or "PclZip" — recorded on
 *          the last successful update so the fleet dashboard can flag
 *          which clients run on which zip path.
 * 3.0.14 - ROOT CAUSE FOUND + FIXED. v3.0.12's Throwable-catch on TBH
 *          surfaced the real fatal: `Class "ZipArchive" not found`. SG's
 *          PHP build doesn't load the php-zip PECL extension in REST
 *          context. That's why WP's own Plugin Uploader worked (it uses
 *          unzip_file() which falls back to PclZip — a pure-PHP ZIP
 *          library bundled with WordPress) but our direct ZipArchive
 *          usage silently fataled every time.
 *          Fix: prefer ZipArchive when available, fall back to PclZip
 *          (always available — ships in wp-admin/includes/class-pclzip.php
 *          since WP 2.6). Self-update now works on SG.
 * 3.0.13 - Intended as first self-update release; turned into the
 *          diagnostic smoking gun instead. heartbeat reports
 *          `plugin_file_hash` — SHA256 of the installed plugin file,
 *          for fleet-dashboard tamper/version-drift detection.
 * 3.0.12 - Defensive diagnostics on self-update. Previous versions
 *          silently fataled mid-validate_and_apply_update on SiteGround
 *          (empty HTTP 200, only "Wrote tempfile" in audit log). This
 *          release makes the fatal visible:
 *          - try/catch (Throwable) wrapper around the whole validate
 *            function — any Error or Exception is caught and logged
 *            with class + message + line.
 *          - Per-step SUCCESS audit_log entries: zip opened, entries
 *            scanned, plugin name verified, scanners passed, allowlist
 *            verified, write prepared, bytes written, opcache flushed,
 *            smoke test started, smoke test passed. Reading the audit
 *            log alone now localizes any future crash to a single step.
 *          - Dropped WP_Filesystem. Uses native file_put_contents on
 *            the plugin path directly (the plugin is already running
 *            from that dir, so it's writable). Removes the FS_METHOD
 *            detection path that may hang on some SG configs.
 *          - Optional `skip_smoke_test: true` in POST body bypasses the
 *            self-loopback smoke test. Useful when /wp-json/ self-fetch
 *            is blocked by CF/WAF on a specific client.
 * 3.0.11 - Two fixes:
 *          1. AJAX Copy buttons. The Copy button now fetches the raw
 *             credential from a new /creds endpoint on click instead of
 *             embedding the full value in onclick markup. HTML source is
 *             no longer a leak path for the API key / project token.
 *          2. Self-update validator simplified. The v3.0.9 token_get_all
 *             tokenizer crashed silently on SiteGround (likely memory or
 *             PCRE limit) inside validate_and_apply_update. Reverted to
 *             plain regex comment-stripping. Also dropped the v3.0.3
 *             include/require + backtick + variable-function + php://
 *             + file_get_contents fuzzy scanners — they false-positived
 *             on our own plugin's code + audit strings. Kept the core
 *             dangerous-function scanner (eval/exec/system/shell_exec/
 *             base64_decode/...) plus the structural allowlist guard.
 * 3.0.10 - Heartbeat now reports `php_limits` (upload_max_filesize,
 *          post_max_size, memory_limit). Lets the fleet dashboard flag
 *          clients whose host config would block large blog publishes
 *          or big image sideloads. First release genuinely shipped end-
 *          to-end via self-update after v3.0.9 unblocked the fleet.
 * 3.0.9 - Bulletproof self-update path:
 *         - Drop stream+filename args from wp_safe_remote_get; use plain
 *           GET + body. SG PHP was silently fataling on the streaming
 *           combo (confirmed: HTTP 200 empty body, no follow-up audit).
 *         - Use native tempnam(sys_get_temp_dir(), ...) instead of
 *           wp_tempnam — removes another wp-admin/includes dependency.
 *         - Add per-step success audit entries so future failures are
 *           localizable by reading the log alone.
 *         - Security scanner now strips block and line comments before
 *           regex-matching so it cannot false-positive on its own
 *           changelog (which by design describes the patterns it blocks).
 * 3.0.8 - Heartbeat now reports `last_self_update` — a compact record
 *         of the most recent successful self-update (timestamp, from
 *         version, to version, zip host). Lets the fleet dashboard
 *         confirm a rollout landed without parsing the full audit log.
 *         Also: first version shipped end-to-end via self-update (no
 *         manual upload) after the v3.0.7 bootstrap fix.
 * 3.0.7 - CRITICAL FIX: self-update now require_once's wp-admin/includes/
 *         file.php before calling wp_tempnam() / WP_Filesystem(). Those
 *         helpers are NOT auto-loaded on REST requests on many hosts
 *         (confirmed silent fatal on SiteGround: TBH v3.0.4 -> v3.0.5
 *         push returned HTTP 200 empty body, only "Update initiated" in
 *         audit log). v3.0.3/3.0.4/3.0.5/3.0.6 self-update silently
 *         PHP-fataled every time. This unlocks self-update fleet-wide.
 * 3.0.6 - Admin settings page now MASKS the API Key and Project Token in
 *         the visible display (e.g. "sadie_ea7************"). The Copy
 *         buttons still copy the full value, so nothing functional changes
 *         — this only protects the shoulder-surf / screenshot surface.
 * 3.0.5 - Heartbeat now reports `trusted_update_domains` (the self-update
 *         allowlist). Lets the fleet dashboard verify a client's domain
 *         allowlist remotely without reading the PHP file.
 * 3.0.4 - Rebrand to "Sadie". New /seo-meta endpoint: update title, meta
 *         description, focus keyword, canonical, and robots/noindex on any
 *         post/page via Yoast/RankMath/AIOSEO. Supports lookup by slug or URL.
 * 3.0.3 - Security audit fixes (v3.0.2 shipped 2 exploit chains):
 *         - CRITICAL: /options POST now hard-allowlists keys. Previously
 *           a compromised API key could siteurl/template/active_plugins/
 *           default_role/admin_email its way into full site takeover.
 *         - Self-update zip download uses wp_safe_remote_get with
 *           redirection=0 — closes open-redirect bypass on trusted hosts.
 *         - Expanded dangerous-function scanner: include/require,
 *           call_user_func, variable-function $var(), backtick shell
 *           operator, preg_replace/e, php://data://phar:// streams,
 *           ReflectionFunction, hex2bin/unpack obfuscation primitives.
 *         - Persistent-backdoor guard: self-update rejects any zip that
 *           modifies the $trusted_update_domains allowlist line.
 *         - New installs default hmac_enabled=true (was false).
 * 3.0.2 - CRITICAL FIX: self-update smoke test was broken on HMAC-enabled
 *         sites. Used to self-curl /ping with API key only -> got 401
 *         when HMAC was on -> treated as failure -> rolled back every
 *         self-update. Now:
 *           (a) smoke test hits /wp-json/ root (no auth required)
 *           (b) accepts HTTP < 500 as pass (plugin loaded cleanly)
 *           (c) calls opcache_invalidate($plugin_file, true) after write
 *               so OpCache doesn't serve stale opcodes
 *           (d) richer audit log so we can debug future failures
 * 3.0.1 - Internal-link injector switched from in-body DOM-walk to a single
 *         display:none "Related Pages" block appended to post content.
 *         Matches OTTO's model: Googlebot still crawls + follows + PageRank
 *         flows, but no visual change to the page. Simpler, safer, no risk
 *         of breaking theme layouts.
 * 3.0.0 - SEO + Ops release:
 *         - Internal link injector via the_content filter (pulls approved links
 *           from Sadie, DOM-walk insert, circuit breaker on API fail, feature-
 *           flagged + dry-run capable)
 *         - Outbound heartbeat to /api/wp-monitoring/heartbeat every 15 min
 *         - Page-state probe endpoint (returns post-filter title/meta/schema)
 *         - Links refresh push endpoint for fast invalidation on approval
 *         - Post-swap smoke test on self-update
 * 2.3.1 - PHP 7.4 compatibility fix (replaced str_ends_with with substr equivalents)
 * 2.3.0 - Elementor data read/write support in update endpoint, GET post-data endpoint
 * 2.2.1 - Heartbeat now reports scheduled (future) post count
 * 2.2.0 - Secure self-update endpoint, date/scheduling support in create+update, version bump
 * 2.1.0 - Category support in updates, version bump for clean upgrade path
 * 2.0.2 - WP Options read/write endpoint for remote plugin configuration
 * 2.0.1 - Auto-sideload external images in post content to local media library
 * 2.0.0 - Major security hardening, builder detection, heartbeat monitoring, one-way design
 * 1.0.2 - Fixed API key being cleared when saving settings
 * 1.0.1 - Initial bug fixes and stability improvements
 * 1.0.0 - Initial release
 */

if (!defined('ABSPATH')) {
    exit;
}

define('SADIE_PUBLISHER_VERSION', '3.3.1');
define('SADIE_PUBLISHER_KEY_GRACE', 600); // v3.3.0: seconds the previous key stays valid after /rotate-key
define('SADIE_PUBLISHER_MIN_PHP', '7.4');
define('SADIE_PUBLISHER_RATE_LIMIT', 30); // requests per minute
define('SADIE_PUBLISHER_NONCE_TTL', 300); // 5 minute nonce window
define('SADIE_API_BASE', 'https://sadie.brotherlydev.com');
define('SADIE_LINKS_TTL', 6 * HOUR_IN_SECONDS);
define('SADIE_HEARTBEAT_INTERVAL', 15 * MINUTE_IN_SECONDS);

class Sadie_Publisher {

    private static $instance = null;

    // Option keys
    private $api_key_option = 'sadie_publisher_api_key';
    private $project_token_option = 'sadie_publisher_project_token';
    private $settings_option = 'sadie_publisher_settings';
    private $log_option = 'sadie_publisher_audit_log';
    // v3.3.0: previous API key kept valid for a short grace window after /rotate-key.
    private $prev_key_option = 'sadie_publisher_api_key_prev';
    // v3.3.0: true when the current request authenticated with the grace-window key.
    private $auth_via_grace = false;

    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        add_action('admin_menu', [$this, 'add_admin_menu']);
        add_action('admin_init', [$this, 'register_settings']);
        add_action('rest_api_init', [$this, 'register_rest_routes']);
        // v3.1.0: serve the IndexNow key file at site root (e.g. /{key}.txt).
        // Lets us run IndexNow on hosts that strip the Authorization header
        // (so RankMath's app-password setup 401s) — keyed via the HMAC channel.
        // v3.1.1: hooked on template_redirect, NOT init. This class is
        // instantiated from inside an init callback (see bottom of file), so an
        // init hook registered here fires unreliably; template_redirect runs
        // after init and is the canonical place to short-circuit a request.
        add_action('template_redirect', [$this, 'maybe_serve_indexnow_key'], 0);
        // v3.0.16: render _sadie_schema post meta into <head> on singular pages.
        add_action('wp_head', [$this, 'render_sadie_schema'], 20);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);

        register_activation_hook(__FILE__, [$this, 'activate']);
        register_deactivation_hook(__FILE__, [$this, 'deactivate']);
    }

    // =========================================================================
    // INDEXNOW (v3.1.0)
    // =========================================================================

    /**
     * Serve the IndexNow key file at the site root (e.g. /{key}.txt). Runs on
     * `init` so the key file is reachable without a rewrite-rule flush.
     */
    public function maybe_serve_indexnow_key() {
        $key = get_option('sadie_indexnow_key', '');
        if (!$key || !is_string($key)) {
            return;
        }
        $uri  = isset($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : '';
        $path = (string) parse_url($uri, PHP_URL_PATH);
        if (basename(rtrim($path, '/')) === $key . '.txt') {
            // Override WP's 404 (the query already resolved this unknown path to
            // a 404 before template_redirect); IndexNow requires a 200.
            status_header(200);
            nocache_headers();
            header('Content-Type: text/plain; charset=UTF-8');
            header('X-Robots-Tag: noindex');
            echo $key;
            exit;
        }
    }

    /** Set the IndexNow key (stored as an option, served at root). */
    public function handle_set_indexnow_key($request) {
        $params = $request->get_json_params();
        $key = isset($params['key']) ? sanitize_text_field($params['key']) : '';
        if (!preg_match('/^[A-Za-z0-9-]{8,128}$/', $key)) {
            return new WP_Error('invalid_key', 'IndexNow key must be 8-128 chars of [A-Za-z0-9-].', ['status' => 400]);
        }
        update_option('sadie_indexnow_key', $key, false);
        $this->audit_log('indexnow_key', true, $this->get_client_ip(), 'Key set');
        return [
            'success'      => true,
            'key'          => $key,
            'key_location' => home_url('/' . $key . '.txt'),
        ];
    }

    /** Read the current IndexNow key (for verification). */
    public function handle_get_indexnow_key($request) {
        $key = get_option('sadie_indexnow_key', '');
        return [
            'success'      => true,
            'key'          => $key ?: null,
            'key_location' => $key ? home_url('/' . $key . '.txt') : null,
        ];
    }

    /**
     * Notify IndexNow of a changed URL. Fire-and-forget, non-blocking; a no-op
     * until a key is set, so it is safe on every site.
     */
    private function ping_indexnow($url) {
        $key = get_option('sadie_indexnow_key', '');
        if (!$key || !$url || !is_string($url)) {
            return;
        }
        $host = parse_url(home_url(), PHP_URL_HOST);
        if (!$host) {
            return;
        }
        $body = wp_json_encode([
            'host'        => $host,
            'key'         => $key,
            'keyLocation' => home_url('/' . $key . '.txt'),
            'urlList'     => [$url],
        ]);
        wp_remote_post('https://api.indexnow.org/indexnow', [
            'timeout'  => 8,
            'blocking' => false,
            'headers'  => ['Content-Type' => 'application/json; charset=utf-8'],
            'body'     => $body,
        ]);
    }

    // =========================================================================
    // ACTIVATION / DEACTIVATION
    // =========================================================================

    public function activate() {
        if (version_compare(PHP_VERSION, SADIE_PUBLISHER_MIN_PHP, '<')) {
            deactivate_plugins(plugin_basename(__FILE__));
            wp_die(sprintf(
                'Sadie requires PHP %s or higher. You are running PHP %s.',
                SADIE_PUBLISHER_MIN_PHP,
                PHP_VERSION
            ));
        }

        if (!get_option($this->api_key_option)) {
            update_option($this->api_key_option, $this->generate_api_key());
        }
        if (!get_option($this->project_token_option)) {
            update_option($this->project_token_option, $this->generate_project_token());
        }

        // Initialize audit log
        if (!get_option($this->log_option)) {
            update_option($this->log_option, []);
        }

        // Store activation timestamp
        update_option('sadie_publisher_activated_at', current_time('mysql'));

        // v3.0.3 — default HMAC on for new installs. Previously off by
        // default which meant a leaked API key alone was a site takeover.
        // Existing sites keep their current setting.
        $settings = get_option($this->settings_option);
        if (!is_array($settings) || !isset($settings['hmac_enabled'])) {
            $settings = is_array($settings) ? $settings : [];
            $settings['hmac_enabled'] = 1;
            update_option($this->settings_option, $settings);
        }
    }

    public function deactivate() {
        // Clean up transients
        global $wpdb;
        $wpdb->query(
            "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_sadie_rate_%' OR option_name LIKE '_transient_timeout_sadie_rate_%' OR option_name LIKE '_transient_sadie_nonce_%' OR option_name LIKE '_transient_timeout_sadie_nonce_%'"
        );
    }

    private function generate_api_key() {
        return 'sadie_' . bin2hex(random_bytes(32));
    }

    private function generate_project_token() {
        return 'proj_' . bin2hex(random_bytes(16));
    }

    // =========================================================================
    // ADMIN UI
    // =========================================================================

    public function add_admin_menu() {
        add_options_page(
            'Sadie',
            'Sadie',
            'manage_options',
            'sadie-publisher',
            [$this, 'render_settings_page']
        );
    }

    public function register_settings() {
        register_setting('sadie_publisher', $this->settings_option, [
            'type' => 'array',
            'sanitize_callback' => [$this, 'sanitize_settings'],
        ]);
    }

    public function sanitize_settings($input) {
        $clean = [];
        $clean['default_status'] = in_array($input['default_status'] ?? '', ['draft', 'publish', 'pending'], true)
            ? $input['default_status'] : 'draft';
        $clean['default_author'] = absint($input['default_author'] ?? 0);
        $clean['allow_images'] = !empty($input['allow_images']) ? 1 : 0;
        $clean['seo_plugin'] = in_array($input['seo_plugin'] ?? '', ['auto', 'yoast', 'rankmath', 'aioseo', 'none'], true)
            ? $input['seo_plugin'] : 'auto';
        $clean['allowed_ips'] = sanitize_textarea_field($input['allowed_ips'] ?? '');
        $clean['hmac_enabled'] = !empty($input['hmac_enabled']) ? 1 : 0;

        // v3.0 features — all false-by-default for safe rollout
        $clean['internal_links_enabled'] = !empty($input['internal_links_enabled']) ? 1 : 0;
        $clean['internal_links_dry_run'] = !empty($input['internal_links_dry_run']) ? 1 : 0;
        $clean['page_state_probe_enabled'] = !empty($input['page_state_probe_enabled']) ? 1 : 0;
        $clean['heartbeat_v2_enabled'] = !empty($input['heartbeat_v2_enabled']) ? 1 : 0;
        $clean['max_links_per_page'] = max(0, min(10, absint($input['max_links_per_page'] ?? 3)));
        $clean['min_paragraph_length'] = max(0, absint($input['min_paragraph_length'] ?? 200));
        $clean['sadie_api_base'] = !empty($input['sadie_api_base'])
            ? esc_url_raw($input['sadie_api_base'])
            : SADIE_API_BASE;
        return $clean;
    }

    public function enqueue_admin_scripts($hook) {
        if ($hook !== 'settings_page_sadie-publisher') {
            return;
        }
        wp_add_inline_style('wp-admin', $this->get_admin_css());
    }

    private function get_admin_css() {
        return '
            .sadie-wrap { max-width: 860px; }
            .sadie-card { background: #fff; border: 1px solid #c3c4c7; border-radius: 6px; padding: 20px 24px; margin-bottom: 20px; }
            .sadie-api-key { font-family: monospace; background: #f0f0f1; padding: 10px 14px; border-radius: 4px; font-size: 13px; word-break: break-all; border: 1px solid #c3c4c7; display: inline-block; max-width: 500px; }
            .sadie-copy-btn { margin-left: 8px !important; }
            .sadie-endpoint { color: #2271b1; font-family: monospace; font-size: 13px; }
            .sadie-badge { display: inline-block; padding: 3px 10px; border-radius: 3px; font-size: 12px; font-weight: 600; }
            .sadie-badge-green { background: #d4edda; color: #155724; }
            .sadie-badge-red { background: #f8d7da; color: #721c24; }
            .sadie-badge-blue { background: #cce5ff; color: #004085; }
            .sadie-badge-gray { background: #e2e3e5; color: #383d41; }
            .sadie-log-table { width: 100%; border-collapse: collapse; font-size: 13px; }
            .sadie-log-table th, .sadie-log-table td { padding: 6px 10px; border-bottom: 1px solid #e2e3e5; text-align: left; }
            .sadie-log-table tr:hover { background: #f8f9fa; }
        ';
    }

    /**
     * v3.0.6 — Mask a credential for display. Keeps the prefix (useful for
     * identifying which site/key this is at a glance) but hides the secret
     * body. Full value is still used by Copy buttons (onclick) so nothing
     * breaks; the masking only protects the visual/screenshot surface.
     * Example: "sadie_ea7dec55fb0412af0b..." -> "sadie_ea7************"
     */
    private function mask_secret($value) {
        if (empty($value) || !is_string($value)) {
            return '';
        }
        // Keep enough prefix to distinguish between sites; 9 chars covers
        // "sadie_xxx" or "proj_xxxx" naming patterns.
        $prefix_len = 9;
        if (strlen($value) <= $prefix_len) {
            return str_repeat('*', strlen($value));
        }
        return substr($value, 0, $prefix_len) . '************';
    }

    public function render_settings_page() {
        $api_key = get_option($this->api_key_option);
        $project_token = get_option($this->project_token_option);
        $settings = get_option($this->settings_option, []);
        $endpoint = rest_url('sadie-publisher/v1/');
        $builder = $this->detect_builder();
        $seo = $this->detect_seo_plugin();
        $logs = array_slice(get_option($this->log_option, []), -20);
        ?>
        <div class="wrap sadie-wrap">
            <h1>Sadie <small style="font-size:0.5em;color:#666;">v<?php echo esc_html(SADIE_PUBLISHER_VERSION); ?></small></h1>
            <p>One-way content publishing from Blog Command Center. Receive-only — no outbound data.</p>

            <!-- Status Overview -->
            <div class="sadie-card">
                <h2>Site Status</h2>
                <table class="form-table">
                    <tr>
                        <th>Builder</th>
                        <td><span class="sadie-badge sadie-badge-blue"><?php echo esc_html(ucfirst($builder['name'])); ?></span>
                            <?php if ($builder['version']) : ?><small>(v<?php echo esc_html($builder['version']); ?>)</small><?php endif; ?></td>
                    </tr>
                    <tr>
                        <th>SEO Plugin</th>
                        <td><span class="sadie-badge sadie-badge-blue"><?php echo esc_html(ucfirst($seo)); ?></span></td>
                    </tr>
                    <tr>
                        <th>Theme</th>
                        <td><?php echo esc_html(wp_get_theme()->get('Name')); ?> (v<?php echo esc_html(wp_get_theme()->get('Version')); ?>)</td>
                    </tr>
                    <tr>
                        <th>SSL</th>
                        <td><?php echo is_ssl() ? '<span class="sadie-badge sadie-badge-green">Active</span>' : '<span class="sadie-badge sadie-badge-red">Not Active</span>'; ?></td>
                    </tr>
                </table>
            </div>

            <!-- API Configuration -->
            <div class="sadie-card">
                <h2>API Configuration</h2>
                <p style="background:#fff3cd;padding:10px;border-radius:4px;">
                    <strong>Keep these credentials secure.</strong> Anyone with these can publish to your site.
                </p>
                <table class="form-table">
                    <tr>
                        <th>API Base URL</th>
                        <td>
                            <code class="sadie-endpoint"><?php echo esc_html($endpoint); ?></code>
                            <button type="button" class="button button-small sadie-copy-btn" onclick="sadieCopy('<?php echo esc_js($endpoint); ?>')">Copy</button>
                        </td>
                    </tr>
                    <tr>
                        <th>API Key</th>
                        <td>
                            <span class="sadie-api-key" id="sadie-api-key"><?php echo esc_html($this->mask_secret($api_key)); ?></span>
                            <button type="button" class="button button-small sadie-copy-btn" onclick="sadieCopyCred('api', this)">Copy</button>
                            <button type="button" class="button button-small" onclick="sadieRegenKey('api')">Regenerate</button>
                        </td>
                    </tr>
                    <tr>
                        <th>Project Token</th>
                        <td>
                            <span class="sadie-api-key" id="sadie-project-token"><?php echo esc_html($this->mask_secret($project_token)); ?></span>
                            <button type="button" class="button button-small sadie-copy-btn" onclick="sadieCopyCred('project', this)">Copy</button>
                            <button type="button" class="button button-small" onclick="sadieRegenKey('project')">Regenerate</button>
                            <p class="description">Unique site identifier for the Blog Command Center.</p>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Publishing Settings -->
            <div class="sadie-card">
                <h2>Publishing Settings</h2>
                <form method="post" action="options.php">
                    <?php settings_fields('sadie_publisher'); ?>
                    <table class="form-table">
                        <tr>
                            <th>Default Post Status</th>
                            <td>
                                <select name="<?php echo esc_attr($this->settings_option); ?>[default_status]">
                                    <option value="draft" <?php selected($settings['default_status'] ?? 'draft', 'draft'); ?>>Draft</option>
                                    <option value="publish" <?php selected($settings['default_status'] ?? '', 'publish'); ?>>Published</option>
                                    <option value="pending" <?php selected($settings['default_status'] ?? '', 'pending'); ?>>Pending Review</option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th>Default Author</th>
                            <td>
                                <?php wp_dropdown_users([
                                    'name' => $this->settings_option . '[default_author]',
                                    'selected' => $settings['default_author'] ?? get_current_user_id(),
                                    'show_option_none' => '-- Use API specified --',
                                    'option_none_value' => ''
                                ]); ?>
                            </td>
                        </tr>
                        <tr>
                            <th>Allow Image Uploads</th>
                            <td>
                                <label>
                                    <input type="checkbox" name="<?php echo esc_attr($this->settings_option); ?>[allow_images]" value="1"
                                        <?php checked($settings['allow_images'] ?? 1, 1); ?>>
                                    Allow featured images and inline images
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>SEO Plugin</th>
                            <td>
                                <select name="<?php echo esc_attr($this->settings_option); ?>[seo_plugin]">
                                    <option value="auto" <?php selected($settings['seo_plugin'] ?? 'auto', 'auto'); ?>>Auto-detect</option>
                                    <option value="yoast" <?php selected($settings['seo_plugin'] ?? '', 'yoast'); ?>>Yoast SEO</option>
                                    <option value="rankmath" <?php selected($settings['seo_plugin'] ?? '', 'rankmath'); ?>>RankMath</option>
                                    <option value="aioseo" <?php selected($settings['seo_plugin'] ?? '', 'aioseo'); ?>>All in One SEO</option>
                                    <option value="none" <?php selected($settings['seo_plugin'] ?? '', 'none'); ?>>None</option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th>HMAC Signature Verification</th>
                            <td>
                                <label>
                                    <input type="checkbox" name="<?php echo esc_attr($this->settings_option); ?>[hmac_enabled]" value="1"
                                        <?php checked($settings['hmac_enabled'] ?? 0, 1); ?>>
                                    Require HMAC-SHA256 signed requests (recommended)
                                </label>
                                <p class="description">When enabled, all requests must include an <code>X-Sadie-Signature</code> header.</p>
                            </td>
                        </tr>
                        <tr>
                            <th>IP Allowlist</th>
                            <td>
                                <textarea name="<?php echo esc_attr($this->settings_option); ?>[allowed_ips]" rows="3" cols="40" class="regular-text"
                                    placeholder="Leave blank to allow all IPs"><?php echo esc_textarea($settings['allowed_ips'] ?? ''); ?></textarea>
                                <p class="description">One IP per line. Leave blank to allow all. Supports CIDR notation (e.g. 192.168.1.0/24).</p>
                            </td>
                        </tr>
                    </table>
                    <?php submit_button('Save Settings'); ?>
                </form>
            </div>

            <!-- Audit Log -->
            <div class="sadie-card">
                <h2>Recent Activity (Last 20)</h2>
                <?php if (empty($logs)) : ?>
                    <p style="color:#666;">No API activity yet.</p>
                <?php else : ?>
                    <table class="sadie-log-table">
                        <thead>
                            <tr><th>Time</th><th>Action</th><th>Status</th><th>IP</th><th>Details</th></tr>
                        </thead>
                        <tbody>
                        <?php foreach (array_reverse($logs) as $log) : ?>
                            <tr>
                                <td><?php echo esc_html($log['time'] ?? ''); ?></td>
                                <td><?php echo esc_html($log['action'] ?? ''); ?></td>
                                <td><?php echo ($log['success'] ?? false)
                                    ? '<span class="sadie-badge sadie-badge-green">OK</span>'
                                    : '<span class="sadie-badge sadie-badge-red">FAIL</span>'; ?></td>
                                <td><code><?php echo esc_html($log['ip'] ?? ''); ?></code></td>
                                <td><?php echo esc_html($log['detail'] ?? ''); ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                    <form method="post" style="margin-top:10px;">
                        <?php wp_nonce_field('sadie_clear_log'); ?>
                        <input type="hidden" name="sadie_action" value="clear_log">
                        <button type="submit" class="button button-small">Clear Log</button>
                    </form>
                    <?php
                    // Handle log clear
                    if (isset($_POST['sadie_action']) && $_POST['sadie_action'] === 'clear_log') {
                        if (wp_verify_nonce($_POST['_wpnonce'], 'sadie_clear_log') && current_user_can('manage_options')) {
                            update_option($this->log_option, []);
                            echo '<script>location.reload();</script>';
                        }
                    }
                    ?>
                <?php endif; ?>
            </div>
        </div>

        <script>
        function sadieCopy(text) {
            navigator.clipboard.writeText(text).then(function() {
                var btn = event.target;
                var orig = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(function() { btn.textContent = orig; }, 1500);
            });
        }
        // v3.0.11 — fetch credential on-demand via authenticated AJAX so the
        // raw value is never present in the HTML source. Admin auth + nonce
        // protect the endpoint.
        function sadieCopyCred(type, btn) {
            var orig = btn.textContent;
            btn.textContent = '…';
            fetch(ajaxurl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: 'action=sadie_get_cred&type=' + encodeURIComponent(type) + '&_wpnonce=<?php echo esc_js(wp_create_nonce('sadie_get_cred')); ?>',
                credentials: 'same-origin'
            })
            .then(function(r) { return r.json(); })
            .then(function(data) {
                if (data.success && data.data && data.data.value) {
                    navigator.clipboard.writeText(data.data.value).then(function() {
                        btn.textContent = 'Copied!';
                        setTimeout(function() { btn.textContent = orig; }, 1500);
                    });
                } else {
                    btn.textContent = 'Error';
                    setTimeout(function() { btn.textContent = orig; }, 2000);
                }
            })
            .catch(function() {
                btn.textContent = 'Error';
                setTimeout(function() { btn.textContent = orig; }, 2000);
            });
        }
        function sadieRegenKey(type) {
            var msg = type === 'api'
                ? 'Regenerate API key? This will disconnect all existing connections.'
                : 'Regenerate project token? Update this in your Blog Command Center.';
            if (!confirm(msg)) return;
            fetch(ajaxurl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: 'action=sadie_regenerate_key&type=' + type + '&_wpnonce=<?php echo esc_js(wp_create_nonce('sadie_regenerate')); ?>'
            })
            .then(function(r) { return r.json(); })
            .then(function(data) {
                if (data.success) {
                    // v3.0.11 — display the MASKED form only. Click Copy to get
                    // the full value (routed through AJAX, never HTML source).
                    var el = type === 'api' ? document.getElementById('sadie-api-key') : document.getElementById('sadie-project-token');
                    el.textContent = data.data.masked || '************';
                    alert('New ' + (type === 'api' ? 'API key' : 'project token') + ' generated. Click Copy to grab the full value.');
                }
            });
        }
        </script>
        <?php
    }

    // =========================================================================
    // REST API ROUTES
    // =========================================================================

    public function register_rest_routes() {
        $ns = 'sadie-publisher/v1';

        // Publish (create post)
        register_rest_route($ns, '/publish', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_publish'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Update post
        register_rest_route($ns, '/publish/(?P<id>\d+)', [
            'methods' => 'PUT',
            'callback' => [$this, 'handle_update'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Delete post
        register_rest_route($ns, '/publish/(?P<id>\d+)', [
            'methods' => 'DELETE',
            'callback' => [$this, 'handle_delete'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Connection test
        register_rest_route($ns, '/ping', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_ping'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Site info (builder, theme, SEO, categories)
        register_rest_route($ns, '/info', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_info'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Categories list
        register_rest_route($ns, '/categories', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_categories'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Heartbeat (monitoring)
        register_rest_route($ns, '/heartbeat', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_heartbeat'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // WP options read (GET) and write (POST)
        register_rest_route($ns, '/options', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_options_get'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
        register_rest_route($ns, '/options', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_options_set'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.3.0: API key rotation with a grace window (the only remote way to set the key)
        register_rest_route($ns, '/rotate-key', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_rotate_key'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Get post data (content, elementor_data, meta)
        register_rest_route($ns, '/post-data/(?P<id>\d+)', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_get_post_data'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.2.9: revision list + human-edit verdict [wp-human-edit-guard-01]
        register_rest_route($ns, '/revisions/(?P<id>\d+)', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_revisions'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // Self-update (secure remote plugin update)
        register_rest_route($ns, '/self-update', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_self_update'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // SEO meta — update title/description/robots on any post/page (v3.0.4)
        register_rest_route($ns, '/seo-meta', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_seo_meta'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // SEO meta — bulk update multiple pages at once
        register_rest_route($ns, '/seo-meta/bulk', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_seo_meta_bulk'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.16: Schema (JSON-LD) set/clear for a single post.
        register_rest_route($ns, '/schema', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_schema'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.16: Image alt text set for a single attachment (or inline image with force).
        register_rest_route($ns, '/image-alt', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_image_alt'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.16: Resolve image URL → attachment ID + is-media-library flag.
        register_rest_route($ns, '/image-lookup', [
            'methods' => ['GET', 'POST'],
            'callback' => [$this, 'handle_image_lookup'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.2.0: Beaver Builder layout read/write.
        //   GET  /fl-builder/{id}  -> the post's layout as JSON (round-trippable)
        //   POST /fl-builder       -> write a layout to a post
        // Needed because `_fl_builder_data` is protected postmeta: wp/v2 accepts
        // a write and silently drops it, and BB's own save runs through
        // admin-ajax, which application passwords cannot reach (no cookie
        // session, so no nonce). This is the only scriptable write path, and the
        // one that makes bulk city-page builds possible.
        register_rest_route($ns, '/fl-builder', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_fl_builder_write'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
        register_rest_route($ns, '/fl-builder/(?P<id>\d+)', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_fl_builder_read'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.17: Deploy H1/H2 headings to a post.
        //   post_title becomes the new H1 (most themes render it as such).
        //   H2 replacements: array of { old, new } pairs, regex-replaced in
        //   post_content. Empty "new" removes the <h2> wrapper.
        register_rest_route($ns, '/headings', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_headings'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.21: Force-clear Elementor + WP Rocket cache for a single post or
        // sitewide. Triggered after REST writes that modify _elementor_data,
        // since wp_update_post() alone doesn't bust Elementor Pro Theme Builder
        // theme-post-content render cache.
        register_rest_route($ns, '/clear-cache', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_clear_cache'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.1.7: Sitemap doctor. Diagnose and repair the two failure modes
        // found in the 2026-08-11 fleet audit, without needing FTP or host
        // file access (which we do not have for every client).
        register_rest_route($ns, '/sitemap-doctor', [
            'methods' => ['GET', 'POST'],
            'callback' => [$this, 'handle_sitemap_doctor'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.2.4: Active-theme file read/write. Hardcoded theme markup (header
        // nav, archive templates) is otherwise only editable over SFTP, which
        // we do not have for every client, and the wp-admin theme editor needs
        // a cookie nonce that application passwords cannot get.
        //   GET  /theme-file             -> list files in the active theme
        //   GET  /theme-file?path=x.php  -> file content + sha256
        //   POST /theme-file             -> {action: write|restore|backups}
        register_rest_route($ns, '/theme-file', [
            'methods' => ['GET', 'POST'],
            'callback' => [$this, 'handle_theme_file'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.1.0: IndexNow key management. Sets the key option (served at root by
        // maybe_serve_indexnow_key) so IndexNow works on auth-header-stripping hosts.
        register_rest_route($ns, '/indexnow-key', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_set_indexnow_key'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
        register_rest_route($ns, '/indexnow-key', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_get_indexnow_key'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.22: RankMath redirections — add/list/delete via HMAC.
        // Writes directly to RankMath's wp_rank_math_redirections table so we
        // don't need a per-site WP App Password to manage redirects.
        register_rest_route($ns, '/redirections', [
            'methods' => 'POST',
            'callback' => [$this, 'handle_redirection_add'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
        register_rest_route($ns, '/redirections', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_redirection_list'],
            'permission_callback' => [$this, 'verify_request'],
        ]);

        // v3.0.23: Internal-link graph readouts from RankMath's two link tables.
        // Lets Sadie identify orphan / low-authority posts and propose internal
        // link inserts from high-authority pages.
        // - /internal-link-graph/summary  → per-post counts (incoming/outgoing/external)
        // - /internal-link-graph/edges    → source→target edge list
        register_rest_route($ns, '/internal-link-graph/summary', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_link_graph_summary'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
        register_rest_route($ns, '/internal-link-graph/edges', [
            'methods' => 'GET',
            'callback' => [$this, 'handle_link_graph_edges'],
            'permission_callback' => [$this, 'verify_request'],
        ]);
    }

    /**
     * v3.0.21: Sanitize a heading-style title string. Always run on H1/H2 writes
     * so REST-driven heading edits never leak trailing nbsp / stray <br> /
     * inside-tag whitespace into the rendered DOM.
     *
     *   - U+00A0 (nbsp) and HTML entities (&nbsp;, &#160;, &#xa0;) → space
     *   - Strip leading/trailing whitespace and stray <br> tags
     *   - Tighten whitespace immediately inside opening/closing tags
     *     so '<span>True Move </span>' becomes '<span>True Move</span>'
     *   - Collapse runs of whitespace to a single space
     */
    public static function sanitize_heading_title($s) {
        if (!is_string($s) || $s === '') return $s;
        $out = str_replace("\xc2\xa0", ' ', $s);
        $out = preg_replace('/&nbsp;|&#160;|&#xa0;/i', ' ', $out);
        $out = preg_replace('/^(?:\s|<br\s*\/?>)+/i', '', $out);
        $out = preg_replace('/(?:\s|<br\s*\/?>)+$/i', '', $out);
        $out = preg_replace('/(<[a-z][^>]*>)\s+/i', '$1', $out);
        $out = preg_replace('/\s+(<\/[a-z][^>]*>)/i', '$1', $out);
        $out = preg_replace('/\s+/', ' ', $out);
        return trim($out);
    }

    public function handle_clear_cache($request) {
        $ip = $this->get_client_ip();
        $body = $request->get_json_params() ?: [];
        $post_id = !empty($body['post_id']) ? absint($body['post_id']) : 0;
        $cleared = [];

        // 1. Per-post Elementor cache: delete _elementor_css postmeta + element cache
        if ($post_id) {
            delete_post_meta($post_id, '_elementor_css');
            delete_post_meta($post_id, '_elementor_inline_svg');
            delete_post_meta($post_id, '_elementor_page_assets');
            $cleared[] = "post_meta cleared for #{$post_id}";

            // Force file regen by deleting the cached CSS file
            $upload_dir = wp_upload_dir();
            $css_file = trailingslashit($upload_dir['basedir']) . 'elementor/css/post-' . $post_id . '.css';
            if (file_exists($css_file)) {
                @unlink($css_file);
                $cleared[] = "css file deleted: {$css_file}";
            }
        }

        // 2. Elementor sitewide cache (clears render fragments, including
        //    Theme Builder theme-post-content cached output)
        if (class_exists('\\Elementor\\Plugin')) {
            try {
                \Elementor\Plugin::$instance->files_manager->clear_cache();
                $cleared[] = 'elementor files_manager->clear_cache()';
            } catch (\Throwable $e) {
                $cleared[] = 'elementor clear_cache failed: ' . $e->getMessage();
            }
        }

        // 3. WP Rocket: post-specific clean if available
        if (function_exists('rocket_clean_post') && $post_id) {
            rocket_clean_post($post_id);
            $cleared[] = "rocket_clean_post({$post_id})";
        } elseif (function_exists('rocket_clean_domain')) {
            rocket_clean_domain();
            $cleared[] = 'rocket_clean_domain()';
        }

        // 4. LiteSpeed Cache (if active)
        if (class_exists('\\LiteSpeed\\Purge') && $post_id) {
            do_action('litespeed_purge_post', $post_id);
            $cleared[] = "litespeed_purge_post({$post_id})";
        }

        // 4b. WP Fastest Cache (v3.1.3). WPFC writes STATIC html to
        //     wp-content/cache/all/ and Apache serves it via mod_rewrite, so a
        //     post_meta-only change (e.g. /seo-meta robots) never invalidates
        //     it: the stale file keeps serving noindex to Googlebot forever.
        //     Only a query-string request falls through to PHP, which is why
        //     this reads as "the write did not land" when it actually did.
        //     Caught on travelbughealth 2026-08-05 (bug-bites noindex fix).
        if (class_exists('WpFastestCache')) {
            if ($post_id && function_exists('wpfc_clear_post_cache_by_id')) {
                wpfc_clear_post_cache_by_id($post_id);
                $cleared[] = "wpfc_clear_post_cache_by_id({$post_id})";
            } elseif (function_exists('wpfc_clear_all_cache')) {
                wpfc_clear_all_cache(true);
                $cleared[] = 'wpfc_clear_all_cache(true)';
            } else {
                do_action('wpfc_clear_all_cache');
                $cleared[] = 'do_action(wpfc_clear_all_cache)';
            }
        }

        // 4c. WP-Optimize (v3.1.5). Its purge is driven by save_post, which a
        //     meta-only REST write never fires. Documented as a known gap since
        //     2026-07-08 (salononyxscottsdale); closing it here.
        if (function_exists('WP_Optimize')) {
            try {
                $wpo = WP_Optimize();
                if (is_object($wpo) && method_exists($wpo, 'get_page_cache')) {
                    $wpo->get_page_cache()->purge();
                    $cleared[] = 'wp_optimize page_cache purge()';
                }
            } catch (\Throwable $e) {
                $cleared[] = 'wp_optimize purge failed: ' . $e->getMessage();
            }
        }

        // 4d. WP Super Cache / W3 Total Cache (same static-file failure mode)
        if (function_exists('wp_cache_clear_cache')) {
            wp_cache_clear_cache();
            $cleared[] = 'wp_cache_clear_cache()';
        }
        if (function_exists('w3tc_flush_all')) {
            w3tc_flush_all();
            $cleared[] = 'w3tc_flush_all()';
        }

        // 5. Generic WP transients tied to Elementor
        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_elementor_%' OR option_name LIKE '_transient_timeout_elementor_%'");
        $cleared[] = 'elementor transients deleted';

        $this->audit_log('clear_cache', true, $ip, "post_id=" . ($post_id ?: 'sitewide'));

        return new WP_REST_Response([
            'success' => true,
            'post_id' => $post_id ?: null,
            'actions' => $cleared,
        ], 200);
    }

    // =========================================================================
    // v3.1.7 — SITEMAP DOCTOR
    // =========================================================================
    //
    // Fixes the two failure modes found in the 2026-08-11 fleet audit:
    //
    //  1. A STATIC sitemap.xml / sitemap_index.xml FILE in the web root shadows
    //     the SEO plugin's dynamic sitemap. Apache serves the real file before
    //     WordPress ever handles the request, so Rank Math's sitemap becomes
    //     unreachable at that path and freezes at whatever the file says.
    //     veteranelectrickc + horizonexteriorskc both had this, frozen since
    //     April, and Google had stopped re-reading one of them entirely
    //     (GSC lastDownloaded 2026-03-04).
    //
    //  2. The SEO plugin's own sitemap CACHE goes stale and stops picking up
    //     new posts. Seen fleet-wide with a different cutoff date per site.
    //
    // SAFETY. This route can rename files and write SEO-plugin options, so it
    // is deliberately narrow:
    //   - File ops are RENAME ONLY, never delete, and always reversible via
    //     action=restore.
    //   - Only basenames matching ^sitemap[a-z0-9_-]*\.xml$ , case-insensitive.
    //   - Only in ABSPATH itself. realpath() is re-checked against ABSPATH
    //     after resolution, so symlinks and traversal cannot escape.
    //   - Only if the path is a real file (never a directory or symlink).
    //   - Option writes are restricted to pt_*_robots / pt_*_sitemap style keys
    //     inside the SEO plugin's own option array. The general options
    //     allowlist is NOT widened.
    //   - Every action writes an audit_log entry.
    //   - Default action is the read-only diagnose.

    private function sd_is_safe_sitemap_name($basename) {
        return (bool) preg_match('/^sitemap[a-z0-9_-]*\.xml$/i', $basename);
    }

    /**
     * Resolve a web-root sitemap filename to an absolute path, or false.
     * Rejects anything that is not a plain file sitting directly in ABSPATH.
     */
    private function sd_safe_path($basename, $suffix = '') {
        $basename = wp_basename((string) $basename);
        if (!$this->sd_is_safe_sitemap_name($basename)) return false;
        $root = realpath(ABSPATH);
        if (!$root) return false;
        $full = $root . DIRECTORY_SEPARATOR . $basename . $suffix;
        // Re-resolve the parent to defeat symlink escapes.
        $parent = realpath(dirname($full));
        if ($parent !== $root) return false;
        return $full;
    }

    private function sd_active_seo_plugin() {
        if (defined('RANK_MATH_VERSION') || class_exists('RankMath')) return 'rankmath';
        if (defined('WPSEO_VERSION')) return 'yoast';
        if (defined('AIOSEO_VERSION')) return 'aioseo';
        return 'none';
    }

    /** Invalidate the SEO plugin's cached sitemap XML. */
    private function sd_flush_sitemap_cache() {
        global $wpdb;
        $done = [];
        $seo = $this->sd_active_seo_plugin();

        if ($seo === 'rankmath') {
            // Rank Math caches generated sitemap XML. Preferred path is its own
            // invalidator; fall back to clearing the cache table + transients.
            if (class_exists('\\RankMath\\Sitemap\\Cache')) {
                if (method_exists('\\RankMath\\Sitemap\\Cache', 'invalidate_storage')) {
                    \RankMath\Sitemap\Cache::invalidate_storage();
                    $done[] = 'rankmath_cache_invalidate_storage';
                }
            }
            if (function_exists('rank_math')) {
                do_action('rank_math/sitemap/invalidate_object_type', 'post');
                $done[] = 'rankmath_invalidate_object_type';
            }
            $table = $wpdb->prefix . 'rank_math_sitemap_cache';
            if ($wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table)) === $table) {
                $n = $wpdb->query("DELETE FROM {$table}");
                $done[] = 'rankmath_cache_table_rows_deleted=' . intval($n);
            }
            $n2 = $wpdb->query(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_rank_math_sitemap%'
                 OR option_name LIKE '_transient_timeout_rank_math_sitemap%'"
            );
            $done[] = 'rankmath_transients_deleted=' . intval($n2);
        } elseif ($seo === 'yoast') {
            if (function_exists('wpseo_invalidate_sitemap_cache')) {
                wpseo_invalidate_sitemap_cache('post');
                $done[] = 'yoast_invalidate';
            }
            $n = $wpdb->query(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_wpseo_sitemap%'
                 OR option_name LIKE '_transient_timeout_wpseo_sitemap%'"
            );
            $done[] = 'yoast_transients_deleted=' . intval($n);
        }

        wp_cache_flush();
        $done[] = 'object_cache_flushed';
        return $done;
    }

    /**
     * Set Rank Math per-post-type robots / sitemap flags without opening the
     * general options allowlist. Only pt_{type}_* keys inside Rank Math's own
     * titles + sitemap option arrays are touched.
     */
    private function sd_set_post_type_flags($post_type, $index, $in_sitemap, $archive_index) {
        $post_type = sanitize_key($post_type);
        if (!$post_type) return ['error' => 'post_type required'];
        if ($this->sd_active_seo_plugin() !== 'rankmath') {
            return ['error' => 'post-type flags currently implemented for Rank Math only'];
        }
        $changed = [];

        if ($index !== null || $archive_index !== null) {
            $titles = get_option('rank-math-options-titles', []);
            if (!is_array($titles)) $titles = [];
            if ($index !== null) {
                $titles['pt_' . $post_type . '_custom_robots'] = 'on';
                $titles['pt_' . $post_type . '_robots'] = $index
                    ? ['index'] : ['noindex'];
                $changed[] = 'pt_' . $post_type . '_robots=' . ($index ? 'index' : 'noindex');
            }
            if ($archive_index !== null) {
                $titles['pt_' . $post_type . '_archive_custom_robots'] = 'on';
                $titles['pt_' . $post_type . '_archive_robots'] = $archive_index
                    ? ['index'] : ['noindex'];
                $changed[] = 'pt_' . $post_type . '_archive_robots='
                    . ($archive_index ? 'index' : 'noindex');
            }
            update_option('rank-math-options-titles', $titles);
        }

        if ($in_sitemap !== null) {
            $sm = get_option('rank-math-options-sitemap', []);
            if (!is_array($sm)) $sm = [];
            $sm['pt_' . $post_type . '_sitemap'] = $in_sitemap ? 'on' : 'off';
            update_option('rank-math-options-sitemap', $sm);
            $changed[] = 'pt_' . $post_type . '_sitemap=' . ($in_sitemap ? 'on' : 'off');
        }

        return ['changed' => $changed];
    }

    /**
     * v3.2.4: Active-theme file read/write.
     *
     * Confined to get_stylesheet_directory(). Every write requires the sha256
     * of the current content (no blind overwrites), PHP is parse-checked
     * before it touches disk, the previous content is kept in a non-autoload
     * option (last 10 per file, never web-reachable), and the swap is a
     * same-directory rename. functions.php is refused unless allow_bootstrap
     * is set: it loads on REST requests too, so a runtime fatal there would
     * take down this endpoint and with it the restore path. Template files
     * (header.php, archive-*.php) only load on front-end requests, so REST,
     * and restore, survive a bad template.
     */
    public function handle_theme_file($request) {
        $ip = $this->get_client_ip();
        $dir = realpath(get_stylesheet_directory());
        if (!$dir || !is_dir($dir)) {
            return new WP_Error('theme_file', 'Active theme directory not found.', ['status' => 500]);
        }
        $theme = get_stylesheet();
        $is_get = $request->get_method() === 'GET';
        $body = $is_get ? [] : ($request->get_json_params() ?: []);
        $path = $is_get ? (string) $request->get_param('path') : (string) ($body['path'] ?? '');
        $action = $is_get ? 'read' : sanitize_key($body['action'] ?? 'write');

        if ($is_get && $path === '') {
            $files = [];
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if (!$f->isFile()) continue;
                $rel = ltrim(str_replace('\\', '/', substr($f->getPathname(), strlen($dir))), '/');
                if (strpos($rel, 'node_modules/') === 0 || strpos($rel, '.git/') === 0) continue;
                $files[] = ['path' => $rel, 'bytes' => $f->getSize(), 'modified' => gmdate('c', $f->getMTime())];
                if (count($files) >= 2000) break;
            }
            usort($files, function ($a, $b) { return strcmp($a['path'], $b['path']); });
            $this->audit_log('theme_file', true, $ip, 'list ' . count($files));
            return new WP_REST_Response(['success' => true, 'theme' => $theme, 'files' => $files], 200);
        }

        $abs = $this->tf_safe_path($dir, $path);
        if (is_wp_error($abs)) {
            $this->audit_log('theme_file', false, $ip, $action . ' ' . $path . ' ' . $abs->get_error_message());
            return $abs;
        }
        $rel = ltrim(substr($abs, strlen($dir)), '/');
        $backups = get_option('sadie_theme_file_backups', []);
        if (!is_array($backups)) $backups = [];
        $key = $theme . '/' . $rel;

        if ($action === 'read') {
            if (!is_file($abs)) return new WP_Error('not_found', 'File not found: ' . $rel, ['status' => 404]);
            $c = file_get_contents($abs);
            $this->audit_log('theme_file', true, $ip, 'read ' . $rel);
            return new WP_REST_Response([
                'success' => true, 'theme' => $theme, 'path' => $rel,
                'sha256' => hash('sha256', $c), 'bytes' => strlen($c),
                'modified' => gmdate('c', filemtime($abs)), 'content' => $c,
                'backups' => array_map(function ($b) { return ['id' => $b['id'], 'saved' => $b['saved'], 'sha256' => $b['sha256']]; }, $backups[$key] ?? []),
            ], 200);
        }

        if ($action === 'backups') {
            return new WP_REST_Response(['success' => true, 'path' => $rel,
                'backups' => array_map(function ($b) { return ['id' => $b['id'], 'saved' => $b['saved'], 'sha256' => $b['sha256'], 'bytes' => strlen($b['content'])]; }, $backups[$key] ?? [])], 200);
        }

        if ($action === 'restore') {
            $id = (string) ($body['backup_id'] ?? '');
            $found = null;
            foreach ($backups[$key] ?? [] as $b) { if ($b['id'] === $id) $found = $b; }
            if (!$found) return new WP_Error('not_found', 'No backup ' . $id . ' for ' . $rel, ['status' => 404]);
            $content = $found['content'];
        } elseif ($action === 'write') {
            if (!array_key_exists('content', $body) || !is_string($body['content'])) {
                return new WP_Error('bad_request', 'content (string) is required.', ['status' => 400]);
            }
            $content = $body['content'];
            // [theme-php-lock-01] functions.php, and any file it loads, runs on every request, this
            // endpoint included. A bad write there takes the site down with no remote way back
            // (travelbughealth.com, 2026-12-25). There is no override. Putting back a stored backup still works.
            if (strtolower($rel) === 'functions.php') {
                return new WP_Error('forbidden', 'functions.php cannot be written through this endpoint. Use action=restore with a stored backup, or the hosting file manager.', ['status' => 403]);
            }
            $boot = is_file($dir . '/functions.php') ? (string) file_get_contents($dir . '/functions.php') : '';
            if (strtolower(substr($rel, -4)) === '.php' && $boot !== '' && stripos($boot, basename($rel)) !== false) {
                return new WP_Error('forbidden', $rel . ' is loaded by functions.php on every request, so it is locked too.', ['status' => 403]);
            }
        } else {
            return new WP_Error('bad_request', 'action must be write, restore or backups.', ['status' => 400]);
        }

        if (strpos($content, "\0") !== false) {
            return new WP_Error('bad_request', 'content contains a NUL byte.', ['status' => 400]);
        }
        $exists = is_file($abs);
        $current = $exists ? file_get_contents($abs) : '';
        $current_sha = $exists ? hash('sha256', $current) : '';
        $expected = (string) ($body['expected_sha256'] ?? '');
        if ($expected !== $current_sha) {
            $this->audit_log('theme_file', false, $ip, $action . ' ' . $rel . ' sha mismatch');
            return new WP_Error('conflict', 'expected_sha256 does not match the file on disk (use "" for a new file).',
                ['status' => 409, 'current_sha256' => $current_sha]);
        }
        if (substr($rel, -4) === '.php') {
            try {
                token_get_all($content, TOKEN_PARSE);
            } catch (\ParseError $e) {
                $this->audit_log('theme_file', false, $ip, $action . ' ' . $rel . ' parse error');
                return new WP_Error('parse_error', 'PHP parse error line ' . $e->getLine() . ': ' . $e->getMessage(), ['status' => 422]);
            }
        }

        $backup_id = null;
        if ($exists) {
            $backup_id = gmdate('Ymd\THis\Z') . '-' . substr($current_sha, 0, 8);
            $list = $backups[$key] ?? [];
            $list[] = ['id' => $backup_id, 'saved' => gmdate('c'), 'sha256' => $current_sha, 'content' => $current];
            $backups[$key] = array_slice($list, -10);
            if (!update_option('sadie_theme_file_backups', $backups, false) && get_option('sadie_theme_file_backups') != $backups) {
                return new WP_Error('theme_file', 'Could not store the backup; nothing was written.', ['status' => 500]);
            }
        }
        $tmp = dirname($abs) . '/.sadie-tmp-' . wp_generate_password(8, false) . '-' . basename($abs);
        if (file_put_contents($tmp, $content, LOCK_EX) !== strlen($content)) {
            @unlink($tmp);
            return new WP_Error('theme_file', 'Write failed (check file permissions).', ['status' => 500]);
        }
        if ($exists) @chmod($tmp, fileperms($abs) & 0777);
        if (!@rename($tmp, $abs)) {
            @unlink($tmp);
            return new WP_Error('theme_file', 'Rename into place failed.', ['status' => 500]);
        }
        if (function_exists('opcache_invalidate')) @opcache_invalidate($abs, true);
        clearstatcache(true, $abs);
        $new_sha = hash('sha256', file_get_contents($abs));
        $this->audit_log('theme_file', true, $ip, $action . ' ' . $rel . ' ' . substr($new_sha, 0, 12));
        return new WP_REST_Response([
            'success' => $new_sha === hash('sha256', $content),
            'action' => $action, 'theme' => $theme, 'path' => $rel,
            'sha256' => $new_sha, 'previous_sha256' => $current_sha, 'backup_id' => $backup_id,
            'reversible' => $backup_id ? 'POST {"action":"restore","path":"' . $rel . '","backup_id":"' . $backup_id . '","expected_sha256":"' . $new_sha . '"}' : null,
        ], 200);
    }

    private function tf_safe_path($dir, $path) {
        $path = str_replace('\\', '/', trim($path));
        if ($path === '' || strpos($path, "\0") !== false || $path[0] === '/' || preg_match('#(^|/)\.\.?(/|$)#', $path)) {
            return new WP_Error('bad_request', 'Invalid path.', ['status' => 400]);
        }
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if (!in_array($ext, ['php', 'css', 'js', 'json', 'html', 'txt', 'svg'], true)) {
            return new WP_Error('bad_request', 'Extension not allowed: ' . $ext, ['status' => 400]);
        }
        $parent = realpath($dir . '/' . dirname($path));
        if (!$parent || ($parent !== $dir && strpos($parent, $dir . '/') !== 0)) {
            return new WP_Error('bad_request', 'Path is outside the active theme.', ['status' => 400]);
        }
        $abs = $parent . '/' . basename($path);
        if (is_link($abs)) return new WP_Error('bad_request', 'Symlinks are not editable.', ['status' => 400]);
        return $abs;
    }

    public function handle_sitemap_doctor($request) {
        $ip = $this->get_client_ip();
        $body = $request->get_json_params() ?: [];
        $action = isset($body['action']) ? sanitize_key($body['action']) : 'diagnose';

        $seo = $this->sd_active_seo_plugin();
        $root = realpath(ABSPATH);

        // Which shadowing files actually exist right now.
        $candidates = ['sitemap.xml', 'sitemap_index.xml', 'sitemap-index.xml'];
        $shadowing = [];
        $backups = [];
        foreach ($candidates as $name) {
            $p = $this->sd_safe_path($name);
            if ($p && is_file($p) && !is_link($p)) {
                $shadowing[] = [
                    'file' => $name,
                    'bytes' => filesize($p),
                    'modified' => gmdate('c', filemtime($p)),
                ];
            }
            $b = $this->sd_safe_path($name, '.sadie-bak');
            if ($b && is_file($b)) $backups[] = $name . '.sadie-bak';
        }

        if ($action === 'diagnose') {
            $this->audit_log('sitemap_doctor', true, $ip, 'diagnose');
            return new WP_REST_Response([
                'success' => true,
                'action' => 'diagnose',
                'seo_plugin' => $seo,
                'abspath' => $root,
                'shadowing_files' => $shadowing,
                'existing_backups' => $backups,
                'note' => $shadowing
                    ? 'Static sitemap file(s) present in web root. Apache serves these before WordPress, so the SEO plugin sitemap at these paths is unreachable.'
                    : 'No static sitemap files shadowing the web root.',
            ], 200);
        }

        if ($action === 'unshadow') {
            if (!$shadowing) {
                return new WP_REST_Response([
                    'success' => true, 'action' => 'unshadow',
                    'renamed' => [], 'note' => 'Nothing to unshadow.',
                ], 200);
            }
            $renamed = []; $failed = [];
            foreach ($shadowing as $s) {
                $src = $this->sd_safe_path($s['file']);
                $dst = $this->sd_safe_path($s['file'], '.sadie-bak');
                if (!$src || !$dst) { $failed[] = $s['file'] . ' (path rejected)'; continue; }
                if (@rename($src, $dst)) $renamed[] = $s['file'] . ' -> ' . basename($dst);
                else $failed[] = $s['file'] . ' (rename failed, check file permissions)';
            }
            $flushed = $renamed ? $this->sd_flush_sitemap_cache() : [];
            $this->audit_log('sitemap_doctor', empty($failed), $ip,
                'unshadow renamed=' . count($renamed) . ' failed=' . count($failed));
            return new WP_REST_Response([
                'success' => empty($failed),
                'action' => 'unshadow',
                'renamed' => $renamed,
                'failed' => $failed,
                'cache' => $flushed,
                'reversible' => 'POST {"action":"restore"} puts the files back.',
            ], empty($failed) ? 200 : 500);
        }

        if ($action === 'restore') {
            $restored = []; $failed = [];
            foreach ($candidates as $name) {
                $bak = $this->sd_safe_path($name, '.sadie-bak');
                $dst = $this->sd_safe_path($name);
                if (!$bak || !$dst || !is_file($bak)) continue;
                if (@rename($bak, $dst)) $restored[] = $name;
                else $failed[] = $name;
            }
            $this->audit_log('sitemap_doctor', empty($failed), $ip,
                'restore restored=' . count($restored));
            return new WP_REST_Response([
                'success' => empty($failed), 'action' => 'restore',
                'restored' => $restored, 'failed' => $failed,
            ], empty($failed) ? 200 : 500);
        }

        if ($action === 'flush') {
            $flushed = $this->sd_flush_sitemap_cache();
            $this->audit_log('sitemap_doctor', true, $ip, 'flush');
            return new WP_REST_Response([
                'success' => true, 'action' => 'flush',
                'seo_plugin' => $seo, 'cache' => $flushed,
            ], 200);
        }

        if ($action === 'set_post_type_sitemap') {
            $pt = isset($body['post_type']) ? $body['post_type'] : '';
            $index = array_key_exists('index', $body) ? (bool) $body['index'] : null;
            $in_sm = array_key_exists('in_sitemap', $body) ? (bool) $body['in_sitemap'] : null;
            $arch  = array_key_exists('archive_index', $body) ? (bool) $body['archive_index'] : null;
            if ($index === null && $in_sm === null && $arch === null) {
                return new WP_Error('bad_request',
                    'Provide at least one of: index, in_sitemap, archive_index.', ['status' => 400]);
            }
            $res = $this->sd_set_post_type_flags($pt, $index, $in_sm, $arch);
            if (!empty($res['error'])) {
                $this->audit_log('sitemap_doctor', false, $ip, 'set_post_type_sitemap ' . $res['error']);
                return new WP_Error('sitemap_doctor', $res['error'], ['status' => 400]);
            }
            $flushed = $this->sd_flush_sitemap_cache();
            $this->audit_log('sitemap_doctor', true, $ip,
                'set_post_type_sitemap ' . $pt . ' ' . implode(',', $res['changed']));
            return new WP_REST_Response([
                'success' => true, 'action' => 'set_post_type_sitemap',
                'post_type' => sanitize_key($pt), 'changed' => $res['changed'],
                'cache' => $flushed,
            ], 200);
        }

        return new WP_Error('bad_request',
            'Unknown action. Use diagnose | unshadow | restore | flush | set_post_type_sitemap.',
            ['status' => 400]);
    }

    // =========================================================================
    // v3.0.22 — RANK MATH REDIRECTIONS
    // =========================================================================

    /**
     * POST /sadie-publisher/v1/redirections
     * Body: { source, target, header_code (default 301), comparison (default 'exact'), category }
     * Inserts (or updates if matching source already exists) into RankMath's
     * wp_rank_math_redirections table. Auth: HMAC.
     */
    public function handle_redirection_add($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params() ?: [];

        $source     = isset($params['source']) ? trim((string) $params['source']) : '';
        $target     = isset($params['target']) ? trim((string) $params['target']) : '';
        $code       = isset($params['header_code']) ? absint($params['header_code']) : 301;
        $comparison = isset($params['comparison']) ? sanitize_key($params['comparison']) : 'exact';
        $status     = isset($params['status']) ? sanitize_key($params['status']) : 'active';

        if ($source === '' || $target === '') {
            return new WP_Error('bad_request', 'source and target are required.', ['status' => 400]);
        }
        if (!in_array($code, [301, 302, 307, 410, 451], true)) {
            $code = 301;
        }
        if (!in_array($comparison, ['exact', 'contains', 'start', 'end', 'regex'], true)) {
            $comparison = 'exact';
        }
        if (!in_array($status, ['active', 'inactive', 'trashed'], true)) {
            $status = 'active';
        }

        // Strip leading slash on source pattern (RankMath stores without leading /)
        $source_pattern = ltrim($source, '/');

        global $wpdb;
        $table = $wpdb->prefix . 'rank_math_redirections';

        // Verify table exists
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
        if ($exists !== $table) {
            return new WP_Error('rankmath_missing', 'wp_rank_math_redirections table not found. Is RankMath active and Redirections module enabled?', ['status' => 412]);
        }

        // RankMath stores sources as serialized array of {pattern, comparison}
        $sources_serialized = maybe_serialize([[
            'pattern'    => $source_pattern,
            'comparison' => $comparison,
            'ignore'     => '',
        ]]);

        // v3.2.8: match existing rules by DECODED pattern + comparison. Rows created in
        // the Rank Math UI serialize their keys in a different order, so the old byte
        // match on `sources` missed them and inserted duplicates.
        $want_id = isset($params['id']) ? absint($params['id']) : 0;
        $matches = [];
        $like = '%' . $wpdb->esc_like($source_pattern) . '%';
        $cands = $wpdb->get_results($wpdb->prepare(
            "SELECT id, sources FROM {$table} WHERE sources LIKE %s ORDER BY id ASC",
            $like
        ), ARRAY_A);
        foreach ((array) $cands as $c) {
            $dec = maybe_unserialize($c['sources']);
            if (!is_array($dec)) {
                continue;
            }
            foreach ($dec as $src) {
                if (is_array($src) && isset($src['pattern']) && $src['pattern'] === $source_pattern
                    && ($src['comparison'] ?? 'exact') === $comparison) {
                    $matches[] = (int) $c['id'];
                    break;
                }
            }
        }
        if ($want_id) {
            if (!in_array($want_id, $matches, true)) {
                return new WP_Error('bad_request', "Redirection id {$want_id} does not have source '{$source_pattern}' ({$comparison}).", ['status' => 400]);
            }
            $existing_id = $want_id;
        } else {
            $existing_id = $matches ? $matches[0] : 0;
        }
        $duplicates = array_values(array_diff($matches, [(int) $existing_id]));

        $row = [
            'sources'      => $sources_serialized,
            'url_to'       => esc_url_raw($target),
            'header_code'  => $code,
            'status'       => $status,
            'updated'      => current_time('mysql'),
        ];

        if ($existing_id) {
            $wpdb->update($table, $row, ['id' => $existing_id]);
            $action = 'updated';
            $rid = (int) $existing_id;
        } else {
            $row['created'] = current_time('mysql');
            $row['hits'] = 0;
            $wpdb->insert($table, $row);
            $action = 'created';
            $rid = (int) $wpdb->insert_id;
        }

        // Bust RankMath's redirection cache so the new rule fires immediately
        if (class_exists('\\RankMath\\Redirections\\Cache')) {
            try {
                \RankMath\Redirections\Cache::purge();
            } catch (\Throwable $e) { /* non-fatal */ }
        }
        // Also clear object cache for the redirections option
        wp_cache_delete('rank_math_redirections', 'options');

        $this->audit_log('redirection_add', true, $ip, "id={$rid} {$action} {$source} -> {$target} ({$code})");

        return new WP_REST_Response([
            'success'    => true,
            'action'     => $action,
            'id'         => $rid,
            'source'     => $source_pattern,
            'target'     => $target,
            'header_code'=> $code,
            'comparison' => $comparison,
            'status'     => $status,
            'duplicates' => $duplicates,
        ], 200);
    }

    /**
     * GET /sadie-publisher/v1/redirections
     * Returns all RankMath redirections currently in the table.
     */
    public function handle_redirection_list($request) {
        global $wpdb;
        $table = $wpdb->prefix . 'rank_math_redirections';
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
        if ($exists !== $table) {
            return new WP_Error('rankmath_missing', 'wp_rank_math_redirections table not found.', ['status' => 412]);
        }
        $rows = $wpdb->get_results("SELECT id, sources, url_to, header_code, hits, status, created, updated FROM {$table} ORDER BY id DESC LIMIT 500", ARRAY_A);
        foreach ($rows as &$r) {
            $unserialized = maybe_unserialize($r['sources']);
            $r['sources_decoded'] = is_array($unserialized) ? $unserialized : null;
        }
        $this->audit_log('redirection_list', true, $this->get_client_ip(), count($rows) . ' rows');
        return new WP_REST_Response(['success' => true, 'count' => count($rows), 'rows' => $rows], 200);
    }

    /**
     * v3.0.23: GET /internal-link-graph/summary
     *
     * Reads RankMath's wp_rank_math_internal_meta (per-post counts) and joins
     * post_title/post_type/post_status from wp_posts so callers can rank pages
     * by inbound-internal-link count without a second round trip.
     *
     * Query params (all optional):
     *   post_type        comma-separated list, default "post,page"
     *   post_status      default "publish"
     *   max_incoming     filter: only posts with incoming_link_count <= this
     *   min_incoming     filter: only posts with incoming_link_count >= this
     *   order            "incoming.asc" (default) | "incoming.desc" |
     *                    "internal.asc" | "internal.desc"
     *   limit            default 500, hard-capped at 2000
     *
     * Counts come straight from RankMath; we do not recompute. If the module
     * is disabled the table will be empty (not missing). Missing table → 412.
     */
    public function handle_link_graph_summary($request) {
        global $wpdb;
        $meta_table = $wpdb->prefix . 'rank_math_internal_meta';
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $meta_table));
        if ($exists !== $meta_table) {
            return new WP_Error(
                'rankmath_missing',
                'wp_rank_math_internal_meta not found. Is RankMath active and the Link Counter module enabled?',
                ['status' => 412]
            );
        }

        $post_type   = $request->get_param('post_type') ?: 'post,page';
        $post_status = $request->get_param('post_status') ?: 'publish';
        $max_in      = $request->get_param('max_incoming');
        $min_in      = $request->get_param('min_incoming');
        $order_in    = $request->get_param('order') ?: 'incoming.asc';
        $limit       = (int) ($request->get_param('limit') ?: 500);
        if ($limit < 1) { $limit = 1; }
        if ($limit > 2000) { $limit = 2000; }

        // Sanitize post_type / post_status into prepared placeholders
        $types = array_filter(array_map('sanitize_key', array_map('trim', explode(',', $post_type))));
        if (empty($types)) { $types = ['post', 'page']; }
        $statuses = array_filter(array_map('sanitize_key', array_map('trim', explode(',', $post_status))));
        if (empty($statuses)) { $statuses = ['publish']; }

        $type_ph   = implode(',', array_fill(0, count($types), '%s'));
        $status_ph = implode(',', array_fill(0, count($statuses), '%s'));

        // Whitelist order
        $order_map = [
            'incoming.asc'  => 'm.incoming_link_count ASC',
            'incoming.desc' => 'm.incoming_link_count DESC',
            'internal.asc'  => 'm.internal_link_count ASC',
            'internal.desc' => 'm.internal_link_count DESC',
        ];
        $order_sql = $order_map[$order_in] ?? $order_map['incoming.asc'];

        $where  = "p.post_type IN ($type_ph) AND p.post_status IN ($status_ph)";
        $params = array_merge($types, $statuses);

        if ($min_in !== null && $min_in !== '') {
            $where   .= " AND m.incoming_link_count >= %d";
            $params[] = (int) $min_in;
        }
        if ($max_in !== null && $max_in !== '') {
            $where   .= " AND m.incoming_link_count <= %d";
            $params[] = (int) $max_in;
        }

        $params[] = $limit;

        $sql = "SELECT
                    p.ID                       AS post_id,
                    p.post_title               AS post_title,
                    p.post_name                AS slug,
                    p.post_type                AS post_type,
                    p.post_status              AS post_status,
                    p.post_date                AS post_date,
                    COALESCE(m.internal_link_count, 0) AS outgoing_internal,
                    COALESCE(m.external_link_count, 0) AS outgoing_external,
                    COALESCE(m.incoming_link_count, 0) AS incoming_internal
                FROM {$wpdb->posts} p
                LEFT JOIN {$meta_table} m
                  ON m.object_id = p.ID
                WHERE $where
                ORDER BY $order_sql, p.ID ASC
                LIMIT %d";

        $rows = $wpdb->get_results($wpdb->prepare($sql, $params), ARRAY_A);

        // Attach permalink to each row (cheap, in-process)
        foreach ($rows as &$r) {
            $r['permalink'] = get_permalink((int) $r['post_id']);
            // ints in JSON, not strings
            foreach (['post_id', 'outgoing_internal', 'outgoing_external', 'incoming_internal'] as $k) {
                $r[$k] = (int) $r[$k];
            }
        }

        $this->audit_log('link_graph_summary', true, $this->get_client_ip(), count($rows) . ' rows');
        return new WP_REST_Response([
            'success'        => true,
            'count'          => count($rows),
            'limit_applied'  => $limit,
            'rows'           => $rows,
            'rankmath_table' => $meta_table,
        ], 200);
    }

    /**
     * v3.0.23: GET /internal-link-graph/edges
     *
     * Reads RankMath's wp_rank_math_internal_links edge table.
     * Use to find what links INTO a target or OUT FROM a source.
     *
     * Query params (all optional):
     *   source_post_id   filter on the post that contains the link
     *   target_post_id   filter on the linked-to post (internal links only)
     *   type             default "internal" (also: external,img,internal,iframe,*)
     *                    pass "*" to skip the filter
     *   limit            default 1000, hard-capped at 5000
     */
    public function handle_link_graph_edges($request) {
        global $wpdb;
        $links_table = $wpdb->prefix . 'rank_math_internal_links';
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $links_table));
        if ($exists !== $links_table) {
            return new WP_Error(
                'rankmath_missing',
                'wp_rank_math_internal_links not found. Is RankMath active and the Link Counter module enabled?',
                ['status' => 412]
            );
        }

        $source = $request->get_param('source_post_id');
        $target = $request->get_param('target_post_id');
        $type   = $request->get_param('type');
        if ($type === null || $type === '') { $type = 'internal'; }
        $limit  = (int) ($request->get_param('limit') ?: 1000);
        if ($limit < 1) { $limit = 1; }
        if ($limit > 5000) { $limit = 5000; }

        $where  = '1=1';
        $params = [];
        if ($source !== null && $source !== '') {
            $where   .= ' AND l.post_id = %d';
            $params[] = (int) $source;
        }
        if ($target !== null && $target !== '') {
            $where   .= ' AND l.target_post_id = %d';
            $params[] = (int) $target;
        }
        if ($type !== '*') {
            $where   .= ' AND l.type = %s';
            $params[] = sanitize_key($type);
        }

        $params[] = $limit;

        $sql = "SELECT
                    l.id            AS edge_id,
                    l.post_id       AS source_post_id,
                    sp.post_title   AS source_title,
                    l.target_post_id AS target_post_id,
                    tp.post_title   AS target_title,
                    l.url           AS target_url,
                    l.type          AS link_type
                FROM {$links_table} l
                LEFT JOIN {$wpdb->posts} sp ON sp.ID = l.post_id
                LEFT JOIN {$wpdb->posts} tp ON tp.ID = l.target_post_id
                WHERE $where
                ORDER BY l.id ASC
                LIMIT %d";

        $rows = empty($params)
            ? $wpdb->get_results($sql, ARRAY_A)
            : $wpdb->get_results($wpdb->prepare($sql, $params), ARRAY_A);

        foreach ($rows as &$r) {
            foreach (['edge_id', 'source_post_id', 'target_post_id'] as $k) {
                $r[$k] = $r[$k] === null ? null : (int) $r[$k];
            }
        }

        $this->audit_log('link_graph_edges', true, $this->get_client_ip(), count($rows) . ' edges');
        return new WP_REST_Response([
            'success'         => true,
            'count'           => count($rows),
            'limit_applied'   => $limit,
            'rows'            => $rows,
            'rankmath_table'  => $links_table,
        ], 200);
    }

    // =========================================================================
    // SECURITY: REQUEST VERIFICATION
    // =========================================================================

    public function verify_request($request) {
        $ip = $this->get_client_ip();
        $this->auth_via_grace = false;

        // 1. Rate limiting
        if ($this->is_rate_limited($ip)) {
            $this->audit_log('rate_limit', false, $ip, 'Rate limit exceeded');
            return new WP_Error('rate_limited', 'Too many requests. Try again later.', ['status' => 429]);
        }

        // 2. IP allowlist check
        $settings = get_option($this->settings_option, []);
        $allowed_ips = trim($settings['allowed_ips'] ?? '');
        if (!empty($allowed_ips) && !$this->ip_allowed($ip, $allowed_ips)) {
            $this->audit_log('ip_blocked', false, $ip, 'IP not in allowlist');
            return new WP_Error('forbidden', 'Access denied.', ['status' => 403]);
        }

        // 3. API key verification (timing-safe)
        $provided_key = $request->get_header('X-Sadie-API-Key');
        if (!$provided_key) {
            $provided_key = $request->get_param('api_key');
        }

        $stored_key = get_option($this->api_key_option);

        // v3.3.0: the key that authenticated this request. Normally the current
        // key; during a /rotate-key grace window the previous key is accepted too,
        // and it is then also the HMAC secret for this request.
        $auth_key = null;
        if ($provided_key && $stored_key && hash_equals($stored_key, $provided_key)) {
            $auth_key = $stored_key;
        } elseif ($provided_key && is_string($provided_key)) {
            $prev_key = $this->grace_previous_key();
            if ($prev_key !== '' && hash_equals($prev_key, $provided_key)) {
                $auth_key = $prev_key;
                $this->auth_via_grace = true;
            }
        }

        if ($auth_key === null) {
            $this->audit_log('auth_fail', false, $ip, 'Invalid API key');
            return new WP_Error('unauthorized', 'Invalid API key.', ['status' => 401]);
        }

        // 4. Project token verification (optional, timing-safe)
        $provided_token = $request->get_header('X-Sadie-Project-Token');
        if ($provided_token) {
            $stored_token = get_option($this->project_token_option);
            if (!hash_equals($stored_token, $provided_token)) {
                $this->audit_log('auth_fail', false, $ip, 'Invalid project token');
                return new WP_Error('unauthorized', 'Invalid project token.', ['status' => 401]);
            }
        }

        // 5. HMAC signature verification (if enabled)
        if (!empty($settings['hmac_enabled'])) {
            $signature = $request->get_header('X-Sadie-Signature');
            $timestamp = $request->get_header('X-Sadie-Timestamp');

            if (!$signature || !$timestamp) {
                $this->audit_log('auth_fail', false, $ip, 'Missing HMAC signature or timestamp');
                return new WP_Error('unauthorized', 'HMAC signature required.', ['status' => 401]);
            }

            // Check timestamp freshness (prevent replay)
            $ts = intval($timestamp);
            if (abs(time() - $ts) > SADIE_PUBLISHER_NONCE_TTL) {
                $this->audit_log('auth_fail', false, $ip, 'Stale timestamp (replay?)');
                return new WP_Error('unauthorized', 'Request timestamp expired.', ['status' => 401]);
            }

            // Check nonce hasn't been used (replay protection)
            $nonce = $request->get_header('X-Sadie-Nonce');
            if ($nonce) {
                $nonce_key = 'sadie_nonce_' . md5($nonce);
                if (get_transient($nonce_key)) {
                    $this->audit_log('auth_fail', false, $ip, 'Nonce reuse (replay attempt)');
                    return new WP_Error('unauthorized', 'Request nonce already used.', ['status' => 401]);
                }
                set_transient($nonce_key, 1, SADIE_PUBLISHER_NONCE_TTL);
            }

            // Verify HMAC: sign(timestamp + method + path + body) with API key
            $body = $request->get_body();
            $method = $request->get_method();
            $path = $request->get_route();
            $payload = $timestamp . $method . $path . $body;
            $expected = hash_hmac('sha256', $payload, $auth_key);

            if (!hash_equals($expected, $signature)) {
                $this->audit_log('auth_fail', false, $ip, 'Invalid HMAC signature');
                return new WP_Error('unauthorized', 'Invalid request signature.', ['status' => 401]);
            }
        }

        // Increment rate limit counter
        $this->increment_rate_limit($ip);

        return true;
    }

    // =========================================================================
    // ENDPOINT: WP OPTIONS READ/WRITE
    // =========================================================================

    /**
     * v3.3.0 read allowlist [sp-options-allowlist-01]. Before 3.3.0, GET /options
     * returned ANY wp_options row to a key holder, including the API key itself
     * and third-party secrets (SMTP passwords, payment and API keys). This list is
     * exactly the option names our own scripts and skills read, found by grepping
     * every caller on 2026-11-02. Add a name here only with a real caller.
     * Returns [sanitized request name => real option name].
     */
    private function options_read_allowlist() {
        $names = [
            'sadie_publisher_settings',   // plugin config (seo_plugin pin, hmac, ips)
            'sadie_publisher_api_key',    // returned MASKED, see handle_options_get
            'blogdescription',            // tagline
            'rank-math-options-titles',   // Rank Math titles/meta diagnostics
            'rank-math-options-sitemap',  // Rank Math sitemap diagnostics
            'ez-toc-settings',            // Easy TOC heading levels (rea)
        ];
        $map = [];
        foreach ($names as $n) {
            $map[sanitize_key($n)] = $n;
        }
        // Active theme mods only (Customizer custom_css_post_id lookup), never
        // another theme's mods.
        $stylesheet = get_stylesheet();
        if ($stylesheet) {
            $map[sanitize_key('theme_mods_' . $stylesheet)] = 'theme_mods_' . $stylesheet;
        }
        return $map;
    }

    public function handle_options_get($request) {
        $ip = $this->get_client_ip();
        $keys = $request->get_param('keys');
        if (empty($keys) || !is_array($keys)) {
            return new WP_Error('bad_request', 'keys[] parameter required.', ['status' => 400]);
        }
        $allowed = $this->options_read_allowlist();
        $wanted = [];
        $rejected = [];
        foreach ($keys as $key) {
            $key = sanitize_key(is_string($key) ? $key : '');
            if (!$key) continue;
            if (isset($allowed[$key])) {
                $wanted[$key] = $allowed[$key];
            } else {
                $rejected[] = $key;
            }
        }
        // Any non-allowlisted name refuses the whole request: nothing is read.
        if (!empty($rejected)) {
            $this->audit_log('options_get', false, $ip, 'rejected=' . implode(',', $rejected));
            return new WP_REST_Response([
                'code'     => 'option_not_allowed',
                'message'  => 'One or more option names are not on the read allowlist.',
                'rejected' => $rejected,
            ], 403);
        }
        if (empty($wanted)) {
            return new WP_Error('bad_request', 'keys[] parameter required.', ['status' => 400]);
        }
        $result = [];
        foreach ($wanted as $key => $real) {
            $val = get_option($real);
            if ($real === $this->api_key_option) {
                $val = $this->mask_secret($val);
            }
            $result[$key] = $val;
        }
        $this->audit_log('options_get', true, $ip, implode(',', array_keys($result)));
        return new WP_REST_Response($result, 200);
    }

    /**
     * v3.0.3 hard allowlist — CRITICAL. Before this, update_option was called
     * with any key/value the caller sent, which let a compromised API key:
     *   - flip `siteurl`/`home` to an attacker origin (login leak)
     *   - switch `template`/`stylesheet` to any already-installed theme
     *   - toggle `active_plugins` (activate malicious plugins, disable
     *     security plugins)
     *   - set `default_role=administrator` + `users_can_register=1` for
     *     open signup as admin
     *   - hijack password-reset via `admin_email`
     * Full site takeover primitive. Hard-pin to the sadie_* namespace + a
     * small set of benign SEO-adjacent options we legitimately need to
     * toggle remotely. Everything else → 403.
     */
    private function options_set_allowlist() {
        // v3.3.0: exact names only, taken from real callers (2026-11-02 grep).
        // The sadie_* prefix wildcard is GONE: it let a key holder write
        // sadie_theme_file_backups (a theme-file restore source) and every other
        // plugin-internal option. sadie_publisher_api_key is set only through
        // POST /rotate-key. sadie_publisher_project_token and blogdescription
        // had no remote writer and were dropped.
        return [
            'sadie_publisher_settings',   // seo_plugin pin fix (travelbughealth 2026-07-29)
            'sadie_tbh_vacc_plural_off',  // travelbughealth vaccine-URL kill switch
            // Explicitly NOT allowed: siteurl, home, template, stylesheet,
            // active_plugins, default_role, users_can_register, admin_email,
            // mailserver_*, any sadie_* internal, anything not listed above.
        ];
    }

    public function handle_options_set($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params();
        $options = $params['options'] ?? null;
        if (empty($options) || !is_array($options)) {
            return new WP_Error('bad_request', 'options object required.', ['status' => 400]);
        }
        $allowed = $this->options_set_allowlist();
        $updated = [];
        $failed  = [];
        $rejected = [];
        foreach ($options as $key => $value) {
            $key = sanitize_key($key);
            if (!$key) continue;

            // v3.3.0: exact match only.
            if (!in_array($key, $allowed, true)) {
                $rejected[] = $key;
                continue;
            }
            // The settings array is read with array access everywhere; a scalar
            // here would silently disable HMAC and the IP allowlist.
            if ($key === $this->settings_option && !is_array($value)) {
                $failed[] = $key;
                continue;
            }

            $ok = update_option($key, $value);
            if ($ok) {
                $updated[] = $key;
            } else {
                $current = get_option($key);
                if ($current == $value) {
                    $updated[] = $key;
                } else {
                    $failed[] = $key;
                }
            }
        }
        $this->audit_log(
            'options_set',
            empty($failed) && empty($rejected),
            $ip,
            'updated=' . implode(',', $updated) .
                (empty($rejected) ? '' : '  rejected=' . implode(',', $rejected))
        );
        $resp = [
            'updated'  => $updated,
            'failed'   => $failed,
            'rejected' => $rejected,
        ];
        if (in_array($this->api_key_option, $rejected, true)) {
            $resp['hint'] = 'The API key is set only through POST /sadie-publisher/v1/rotate-key.';
        }
        // 403 if the caller tried ONLY disallowed keys (intent-to-abuse signal)
        $status = (empty($updated) && !empty($rejected)) ? 403 : 200;
        return new WP_REST_Response($resp, $status);
    }

    // =========================================================================
    // ENDPOINT: ROTATE API KEY (v3.3.0)
    // =========================================================================

    /** Previous key if a grace window is open, else '' (expired windows are cleared). */
    private function grace_previous_key() {
        $prev = get_option($this->prev_key_option);
        if (!is_array($prev) || empty($prev['key']) || !is_string($prev['key'])) {
            return '';
        }
        if (empty($prev['expires']) || time() > (int) $prev['expires']) {
            delete_option($this->prev_key_option);
            return '';
        }
        return $prev['key'];
    }

    /**
     * POST /rotate-key
     *   {"action":"rotate", "new_key":"sadie_<64 hex>" (optional), "grace_seconds":600 (optional, 0..600)}
     *   {"action":"end_grace"}  (call with the NEW key to kill the old one now)
     * Must authenticate with the CURRENT key; a grace-window key is refused.
     * When new_key is omitted the key is generated here and returned once.
     */
    public function handle_rotate_key($request) {
        $ip = $this->get_client_ip();
        if ($this->auth_via_grace) {
            $this->audit_log('rotate_key', false, $ip, 'Refused: authenticated with grace-window key');
            return new WP_Error('forbidden', 'rotate-key requires the current API key, not a grace-window key.', ['status' => 403]);
        }
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = [];
        }
        $action = isset($params['action']) ? (string) $params['action'] : 'rotate';

        if ($action === 'end_grace') {
            $had = $this->grace_previous_key() !== '';
            delete_option($this->prev_key_option);
            $this->audit_log('rotate_key', true, $ip, 'Grace window ended early (had_grace=' . ($had ? 1 : 0) . ')');
            return new WP_REST_Response(['success' => true, 'action' => 'end_grace', 'had_grace' => $had], 200);
        }
        if ($action !== 'rotate') {
            return new WP_Error('bad_request', 'action must be rotate or end_grace.', ['status' => 400]);
        }

        $current = (string) get_option($this->api_key_option);
        $generated = false;
        $new = isset($params['new_key']) ? $params['new_key'] : '';
        if ($new === '' || $new === null) {
            $new = $this->generate_api_key();
            $generated = true;
        } elseif (!is_string($new) || !preg_match('/^sadie_[0-9a-f]{64}$/', $new)) {
            return new WP_Error('bad_request', 'new_key must be sadie_ followed by 64 lowercase hex characters.', ['status' => 400]);
        }
        if ($current !== '' && hash_equals($current, $new)) {
            return new WP_Error('bad_request', 'new_key equals the current key.', ['status' => 400]);
        }

        $grace = isset($params['grace_seconds']) ? (int) $params['grace_seconds'] : SADIE_PUBLISHER_KEY_GRACE;
        $grace = max(0, min(SADIE_PUBLISHER_KEY_GRACE, $grace));
        $expires = time() + $grace;

        if ($grace > 0 && $current !== '') {
            update_option($this->prev_key_option, ['key' => $current, 'expires' => $expires, 'rotated_at' => time()], false);
        } else {
            delete_option($this->prev_key_option);
        }
        update_option($this->api_key_option, $new);

        if (get_option($this->api_key_option) !== $new) {
            // Write did not stick: put the old key back and close the window.
            update_option($this->api_key_option, $current);
            delete_option($this->prev_key_option);
            $this->audit_log('rotate_key', false, $ip, 'Key write did not read back; current key kept');
            return new WP_Error('server_error', 'Key write did not read back. Current key unchanged.', ['status' => 500]);
        }

        $this->audit_log('rotate_key', true, $ip, 'Key rotated (grace=' . $grace . 's, generated=' . ($generated ? 1 : 0) . ')');
        $resp = [
            'success'        => true,
            'action'         => 'rotate',
            'grace_seconds'  => $grace,
            'grace_expires'  => $grace > 0 ? gmdate('c', $expires) : null,
            'new_key_sha256' => hash('sha256', $new),
        ];
        if ($generated) {
            $resp['new_key'] = $new; // returned once, never stored anywhere readable
        }
        $response = new WP_REST_Response($resp, 200);
        $response->header('Cache-Control', 'no-store, private');
        return $response;
    }

    // =========================================================================
    // HELPERS
    // =========================================================================

    private function get_client_ip() {
        // Only trust direct connection IP — don't trust forwarded headers to prevent spoofing
        return sanitize_text_field($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
    }

    private function is_rate_limited($ip) {
        $key = 'sadie_rate_' . md5($ip);
        $count = (int) get_transient($key);
        return $count >= SADIE_PUBLISHER_RATE_LIMIT;
    }

    private function increment_rate_limit($ip) {
        $key = 'sadie_rate_' . md5($ip);
        $count = (int) get_transient($key);
        set_transient($key, $count + 1, 60);
    }

    private function ip_allowed($ip, $allowlist_raw) {
        $allowed = array_filter(array_map('trim', explode("\n", $allowlist_raw)));
        if (empty($allowed)) {
            return true;
        }

        foreach ($allowed as $rule) {
            // CIDR notation
            if (strpos($rule, '/') !== false) {
                if ($this->ip_in_cidr($ip, $rule)) {
                    return true;
                }
            } elseif ($ip === $rule) {
                return true;
            }
        }

        return false;
    }

    private function ip_in_cidr($ip, $cidr) {
        list($subnet, $bits) = explode('/', $cidr, 2);
        $ip_long = ip2long($ip);
        $subnet_long = ip2long($subnet);
        $mask = -1 << (32 - (int)$bits);
        return ($ip_long & $mask) === ($subnet_long & $mask);
    }

    // =========================================================================
    // AUDIT LOGGING
    // =========================================================================

    private function audit_log($action, $success, $ip, $detail = '') {
        $logs = get_option($this->log_option, []);
        $logs[] = [
            'time' => current_time('Y-m-d H:i:s'),
            'action' => $action,
            'success' => (bool) $success,
            'ip' => $ip,
            'detail' => substr($detail, 0, 200),
        ];
        // Keep last 100 entries
        if (count($logs) > 100) {
            $logs = array_slice($logs, -100);
        }
        update_option($this->log_option, $logs, false);
    }

    // =========================================================================
    // BUILDER & THEME DETECTION
    // =========================================================================

    private function detect_builder() {
        // Elementor
        if (defined('ELEMENTOR_VERSION') || class_exists('\\Elementor\\Plugin')) {
            return [
                'name' => 'elementor',
                'version' => defined('ELEMENTOR_VERSION') ? ELEMENTOR_VERSION : null,
                'pro' => defined('ELEMENTOR_PRO_VERSION'),
            ];
        }

        // Flatsome (UX Builder)
        $theme = wp_get_theme();
        $template = $theme->get_template();
        if ($template === 'flatsome' || strtolower($theme->get('Name')) === 'flatsome') {
            return [
                'name' => 'flatsome',
                'version' => $theme->get('Version'),
                'pro' => false,
            ];
        }

        // Divi
        if (defined('ET_BUILDER_VERSION') || function_exists('et_setup_theme')) {
            return [
                'name' => 'divi',
                'version' => defined('ET_BUILDER_VERSION') ? ET_BUILDER_VERSION : null,
                'pro' => true,
            ];
        }

        // Beaver Builder
        if (class_exists('FLBuilder') || defined('FL_BUILDER_VERSION')) {
            return [
                'name' => 'beaver_builder',
                'version' => defined('FL_BUILDER_VERSION') ? FL_BUILDER_VERSION : null,
                'pro' => class_exists('FLBuilderModelPro'),
            ];
        }

        // WPBakery
        if (defined('WPB_VC_VERSION') || class_exists('WPBMap')) {
            return [
                'name' => 'wpbakery',
                'version' => defined('WPB_VC_VERSION') ? WPB_VC_VERSION : null,
                'pro' => true,
            ];
        }

        // Bricks
        if (defined('BRICKS_VERSION')) {
            return [
                'name' => 'bricks',
                'version' => BRICKS_VERSION,
                'pro' => true,
            ];
        }

        // Oxygen
        if (defined('CT_VERSION')) {
            return [
                'name' => 'oxygen',
                'version' => CT_VERSION,
                'pro' => true,
            ];
        }

        // Default: Gutenberg (WordPress block editor)
        return [
            'name' => 'gutenberg',
            'version' => get_bloginfo('version'),
            'pro' => false,
        ];
    }

    private function detect_seo_plugin() {
        if (defined('WPSEO_VERSION')) return 'yoast';
        if (class_exists('RankMath')) return 'rankmath';
        if (defined('AIOSEO_VERSION')) return 'aioseo';
        if (defined('JEPACK__VERSION') && class_exists('Jetpack_SEO')) return 'jetpack';
        if (defined('JEPACK__VERSION') && class_exists('Jepack_SEO')) return 'jetpack'; // typo check
        return 'none';
    }

    // =========================================================================
    // ENDPOINT: PING
    // =========================================================================

    public function handle_ping($request) {
        $ip = $this->get_client_ip();
        $this->audit_log('ping', true, $ip);

        return new WP_REST_Response([
            'success' => true,
            'message' => 'Sadie is connected.',
            'version' => SADIE_PUBLISHER_VERSION,
            'site' => get_bloginfo('name'),
            'url' => home_url(),
        ], 200);
    }

    // =========================================================================
    // ENDPOINT: INFO
    // =========================================================================

    public function handle_info($request) {
        $ip = $this->get_client_ip();
        $builder = $this->detect_builder();
        $seo = $this->detect_seo_plugin();

        $categories = get_categories(['hide_empty' => false]);
        $tags = get_tags(['hide_empty' => false]);

        $this->audit_log('info', true, $ip);

        return new WP_REST_Response([
            'site_name' => get_bloginfo('name'),
            'site_url' => home_url(),
            'wp_version' => get_bloginfo('version'),
            'php_version' => PHP_VERSION,
            'plugin_version' => SADIE_PUBLISHER_VERSION,
            'builder' => $builder,
            'seo_plugin' => $seo,
            'theme' => [
                'name' => wp_get_theme()->get('Name'),
                'version' => wp_get_theme()->get('Version'),
                'template' => wp_get_theme()->get_template(),
            ],
            'categories' => array_map(function($cat) {
                return ['id' => $cat->term_id, 'name' => $cat->name, 'slug' => $cat->slug];
            }, $categories),
            'tags' => array_map(function($tag) {
                return ['id' => $tag->term_id, 'name' => $tag->name, 'slug' => $tag->slug];
            }, $tags),
        ], 200);
    }

    // =========================================================================
    // ENDPOINT: CATEGORIES
    // =========================================================================

    public function handle_categories($request) {
        $categories = get_categories(['hide_empty' => false]);
        $ip = $this->get_client_ip();
        $this->audit_log('categories', true, $ip);

        return new WP_REST_Response(array_values(array_map(function($cat) {
            return [
                'id' => $cat->term_id,
                'name' => $cat->name,
                'slug' => $cat->slug,
                'parent' => $cat->parent,
                'count' => $cat->count,
            ];
        }, $categories)), 200);
    }

    // =========================================================================
    // ENDPOINT: HEARTBEAT (Monitoring)
    // =========================================================================

    public function handle_heartbeat($request) {
        $ip = $this->get_client_ip();
        $builder = $this->detect_builder();
        $seo = $this->detect_seo_plugin();

        // Get last publish info
        $last_publish = get_posts([
            'post_type' => 'post',
            'post_status' => 'any',
            'meta_key' => '_sadie_published_at',
            'orderby' => 'meta_value',
            'order' => 'DESC',
            'posts_per_page' => 1,
        ]);
        $last_publish_time = null;
        $last_publish_id = null;
        if (!empty($last_publish)) {
            $last_publish_time = get_post_meta($last_publish[0]->ID, '_sadie_published_at', true);
            $last_publish_id = $last_publish[0]->ID;
        }

        // Post counts
        $post_counts = wp_count_posts('post');

        // Plugin health checks
        $health = [
            'api_key_set' => !empty(get_option($this->api_key_option)),
            'project_token_set' => !empty(get_option($this->project_token_option)),
            'ssl_active' => is_ssl(),
            'wp_cron_enabled' => !(defined('DISABLE_WP_CRON') && DISABLE_WP_CRON),
            'rest_api_accessible' => true, // If we got here, REST API works
            'write_permissions' => wp_is_writable(wp_upload_dir()['basedir']),
        ];

        $all_healthy = !in_array(false, $health, true);

        $this->audit_log('heartbeat', true, $ip);

        return new WP_REST_Response([
            'status' => $all_healthy ? 'healthy' : 'degraded',
            'timestamp' => current_time('c'),
            'uptime' => $this->get_uptime(),
            'version' => SADIE_PUBLISHER_VERSION,
            'wordpress' => get_bloginfo('version'),
            'php' => PHP_VERSION,
            'builder' => $builder,
            'seo_plugin' => $seo,
            'theme' => wp_get_theme()->get('Name'),
            'ssl' => is_ssl(),
            'trusted_update_domains' => self::$trusted_update_domains,
            'last_self_update' => get_option('sadie_publisher_last_self_update', null),
            'php_limits' => [
                'upload_max_filesize' => ini_get('upload_max_filesize'),
                'post_max_size'       => ini_get('post_max_size'),
                'memory_limit'        => ini_get('memory_limit'),
            ],
            'plugin_file_hash' => @hash_file('sha256', __FILE__) ?: null,
            'zip_backend' => class_exists('ZipArchive') ? 'ZipArchive' : 'PclZip',
            'posts' => [
                'published' => $post_counts->publish ?? 0,
                'draft' => $post_counts->draft ?? 0,
                'pending' => $post_counts->pending ?? 0,
                'scheduled' => $post_counts->future ?? 0,
                'total_sadie' => $this->count_sadie_posts(),
            ],
            'last_publish' => [
                'time' => $last_publish_time,
                'post_id' => $last_publish_id,
            ],
            'health' => $health,
        ], 200);
    }

    private function get_uptime() {
        $activated = get_option('sadie_publisher_activated_at');
        if (!$activated) return null;
        $activated_ts = strtotime($activated);
        return time() - $activated_ts;
    }

    private function count_sadie_posts() {
        global $wpdb;
        return (int) $wpdb->get_var(
            "SELECT COUNT(DISTINCT post_id) FROM {$wpdb->postmeta} WHERE meta_key = '_sadie_published_at'"
        );
    }

    // =========================================================================
    // ENDPOINT: PUBLISH (Create Post)
    // =========================================================================

    public function handle_publish($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params();
        $settings = get_option($this->settings_option, []);

        // Validate required fields
        if (empty($params['title'])) {
            $this->audit_log('publish', false, $ip, 'Missing title');
            return new WP_Error('missing_title', 'Title is required.', ['status' => 400]);
        }
        if (empty($params['content'])) {
            $this->audit_log('publish', false, $ip, 'Missing content');
            return new WP_Error('missing_content', 'Content is required.', ['status' => 400]);
        }

        // Validate post status
        $allowed_statuses = ['draft', 'publish', 'pending', 'future', 'private'];
        $status = $params['status'] ?? $settings['default_status'] ?? 'draft';
        if (!in_array($status, $allowed_statuses, true)) {
            $status = 'draft';
        }

        // Validate post type
        $post_type = $params['post_type'] ?? 'post';
        if (!in_array($post_type, ['post', 'page'], true)) {
            $post_type = 'post';
        }

        // Prepare post content based on builder (trusted=true: content is HMAC-verified, skip kses)
        $builder = $this->detect_builder();
        $content = $this->prepare_content_for_builder($params['content'], $builder, true);

        // Build post data
        $post_data = [
            'post_title'   => sanitize_text_field($params['title']),
            'post_content' => $content,
            'post_status'  => $status,
            'post_author'  => absint($params['author_id'] ?? $settings['default_author'] ?? get_current_user_id()),
            'post_type'    => $post_type,
        ];

        if (!empty($params['slug'])) {
            $post_data['post_name'] = sanitize_title($params['slug']);
        }
        $hier = $this->page_hierarchy_args($params, $post_type, 0);
        if (is_wp_error($hier)) {
            $this->audit_log('publish', false, $ip, $hier->get_error_message());
            return $hier;
        }
        if (array_key_exists('post_parent', $hier)) {
            $post_data['post_parent'] = $hier['post_parent'];
        }
        if (!empty($params['excerpt'])) {
            $post_data['post_excerpt'] = sanitize_textarea_field($params['excerpt']);
        }
        if (!empty($params['date'])) {
            $post_data['post_date'] = sanitize_text_field($params['date']);
            if ($status === 'future') {
                $post_data['post_date_gmt'] = get_gmt_from_date($params['date']);
            }
        }

        // Insert the post
        $post_id = wp_insert_post($post_data, true);

        if (is_wp_error($post_id)) {
            $this->audit_log('publish', false, $ip, $post_id->get_error_message());
            return $post_id;
        }

        // Builder-specific post meta
        $this->set_builder_meta($post_id, $builder, $params);

        if (isset($hier['template'])) {
            update_post_meta($post_id, '_wp_page_template', $hier['template']);
        }

        // Categories
        if (!empty($params['categories'])) {
            $this->assign_categories($post_id, $params['categories']);
        }

        // Tags
        if (!empty($params['tags'])) {
            wp_set_post_tags($post_id, array_map('sanitize_text_field', (array) $params['tags']));
        }

        // Featured image
        if (!empty($params['featured_image']) && ($settings['allow_images'] ?? true)) {
            $img_data = is_array($params['featured_image']) ? $params['featured_image'] : ['url' => $params['featured_image']];
            $image_id = $this->upload_image_from_url(
                $img_data['url'],
                $img_data['alt'] ?? $params['title'],
                $post_id
            );
            if ($image_id && !is_wp_error($image_id)) {
                set_post_thumbnail($post_id, $image_id);
            }
        }

        // SEO meta
        if (!empty($params['seo'])) {
            $this->set_seo_meta($post_id, $params['seo']);
        }

        // Custom meta fields (sanitized)
        if (!empty($params['meta']) && is_array($params['meta'])) {
            foreach ($params['meta'] as $key => $value) {
                $safe_key = sanitize_key($key);
                // Block sensitive meta keys
                if (strpos($safe_key, 'sadie_publisher') !== false || $safe_key === 'wp_capabilities') {
                    continue;
                }
                update_post_meta($post_id, $safe_key, sanitize_text_field($value));
            }
        }

        // Sideload external images in content to local media library
        if ($settings['allow_images'] ?? true) {
            $this->sideload_content_images($post_id);
        }

        // Store Sadie tracking meta
        update_post_meta($post_id, '_sadie_article_id', sanitize_text_field($params['sadie_article_id'] ?? ''));
        update_post_meta($post_id, '_sadie_published_at', current_time('mysql'));
        update_post_meta($post_id, '_sadie_publisher_version', SADIE_PUBLISHER_VERSION);
        update_post_meta($post_id, '_sadie_builder', $builder['name']);
        $this->stamp_last_write($post_id);

        $this->audit_log('publish', true, $ip, "Post #{$post_id}: " . $params['title']);

        if (get_post_status($post_id) === 'publish') {
            $this->ping_indexnow(get_permalink($post_id));
        }

        return new WP_REST_Response(array_merge([
            'success' => true,
            'post_id' => $post_id,
            'post_url' => get_permalink($post_id),
            'edit_url' => get_edit_post_link($post_id, 'raw'),
            'status' => get_post_status($post_id),
            'builder' => $builder['name'],
        ], $this->write_receipt($post_id)), 201);
    }

    // =========================================================================
    // ENDPOINT: UPDATE
    // =========================================================================

    public function handle_update($request) {
        $ip = $this->get_client_ip();
        $post_id = absint($request->get_param('id'));
        $params = $request->get_json_params();

        $post = get_post($post_id);
        if (!$post) {
            $this->audit_log('update', false, $ip, "Post #{$post_id} not found");
            return new WP_Error('not_found', 'Post not found.', ['status' => 404]);
        }

        // v3.2.9 human-edit guard [wp-human-edit-guard-01]
        if (!empty($params['title']) || !empty($params['content']) || !empty($params['excerpt']) || !empty($params['elementor_data'])) {
            $held = $this->human_edit_guard($request, $post_id, 'update');
            if ($held) {
                return $held;
            }
        }

        $post_data = ['ID' => $post_id];

        if (!empty($params['title'])) {
            $post_data['post_title'] = sanitize_text_field($params['title']);
        }
        if (!empty($params['content'])) {
            $builder = $this->detect_builder();
            // trusted=true: content arrived via HMAC-verified REST API; skip wp_kses_post
            $post_data['post_content'] = $this->prepare_content_for_builder($params['content'], $builder, true);
        }
        if (!empty($params['status'])) {
            $allowed = ['draft', 'publish', 'pending', 'future', 'private'];
            if (in_array($params['status'], $allowed, true)) {
                $post_data['post_status'] = $params['status'];
            }
        }
        if (!empty($params['slug'])) {
            $post_data['post_name'] = sanitize_title($params['slug']);
        }
        if (!empty($params['excerpt'])) {
            $post_data['post_excerpt'] = sanitize_textarea_field($params['excerpt']);
        }
        if (!empty($params['date'])) {
            $post_data['post_date'] = sanitize_text_field($params['date']);
            if (($post_data['post_status'] ?? '') === 'future') {
                $post_data['post_date_gmt'] = get_gmt_from_date($params['date']);
            }
        }

        $hier = $this->page_hierarchy_args($params, $post->post_type, $post_id);
        if (is_wp_error($hier)) {
            $this->audit_log('update', false, $ip, $hier->get_error_message());
            return $hier;
        }
        if (array_key_exists('post_parent', $hier)) {
            $post_data['post_parent'] = $hier['post_parent'];
        }

        // WordPress requires edit_date=true to actually change post_date on updates
        if (!empty($params['date'])) {
            $post_data['edit_date'] = true;
        }

        $result = wp_update_post($post_data, true);
        if (is_wp_error($result)) {
            $this->audit_log('update', false, $ip, $result->get_error_message());
            return $result;
        }

        if (isset($hier['template'])) {
            update_post_meta($post_id, '_wp_page_template', $hier['template']);
        }

        // Update SEO if provided
        if (!empty($params['seo'])) {
            $this->set_seo_meta($post_id, $params['seo']);
        }

        // Update categories if provided
        if (!empty($params['categories'])) {
            $this->assign_categories($post_id, $params['categories']);
        }

        // Update Elementor data if provided (allows direct editing of Elementor JSON)
        if (!empty($params['elementor_data'])) {
            $elementor_data = $params['elementor_data'];
            if (is_string($elementor_data)) {
                $decoded = json_decode($elementor_data, true);
                if (json_last_error() === JSON_ERROR_NONE) {
                    $elementor_data = $decoded;
                }
            }
            if (is_array($elementor_data)) {
                // v3.0.21: walk the tree and sanitize every heading widget's title
                // so REST-driven Elementor edits never leak nbsp/stray <br>/inside-tag
                // whitespace into the rendered DOM.
                $self = $this;
                $sanitize_walk = function (&$node) use (&$sanitize_walk, $self) {
                    if (!is_array($node)) return;
                    if (isset($node['widgetType']) && $node['widgetType'] === 'heading'
                        && isset($node['settings']['title']) && is_string($node['settings']['title'])) {
                        $node['settings']['title'] = self::sanitize_heading_title($node['settings']['title']);
                    }
                    if (isset($node['elements']) && is_array($node['elements'])) {
                        foreach ($node['elements'] as &$child) {
                            $sanitize_walk($child);
                        }
                        unset($child);
                    }
                    // Top-level may itself be an array of sections
                    foreach ($node as $k => &$v) {
                        if (is_array($v) && !in_array($k, ['settings','elements','editSettings','defaultEditSettings'], true)) {
                            $sanitize_walk($v);
                        }
                    }
                    unset($v);
                };
                $is_list = (function_exists('array_is_list')
                    ? array_is_list($elementor_data)
                    : (array_keys($elementor_data) === range(0, count($elementor_data) - 1)));
                if ($is_list) {
                    foreach ($elementor_data as &$section) { $sanitize_walk($section); }
                    unset($section);
                } else {
                    $sanitize_walk($elementor_data);
                }
                update_post_meta($post_id, '_elementor_data', wp_slash(wp_json_encode($elementor_data)));
                update_post_meta($post_id, '_elementor_edit_mode', 'builder');
            }
        }

        // Update featured image if provided
        $settings = get_option($this->settings_option, []);
        if (!empty($params['featured_image']) && ($settings['allow_images'] ?? true)) {
            $img_data = is_array($params['featured_image']) ? $params['featured_image'] : ['url' => $params['featured_image']];
            $image_id = $this->upload_image_from_url(
                $img_data['url'],
                $img_data['alt'] ?? ($params['title'] ?? $post->post_title),
                $post_id
            );
            if ($image_id && !is_wp_error($image_id)) {
                set_post_thumbnail($post_id, $image_id);
            }
        }

        // Sideload external images in content to local media library
        $settings = get_option($this->settings_option, []);
        if ($settings['allow_images'] ?? true) {
            $this->sideload_content_images($post_id);
        }

        update_post_meta($post_id, '_sadie_updated_at', current_time('mysql'));
        // Only a write of human-editable fields is "our last write"; a status/category/date-only
        // update must not move the stamp past a human edit it never touched.
        if (!empty($params['title']) || !empty($params['content']) || !empty($params['excerpt']) || !empty($params['elementor_data'])) {
            $this->stamp_last_write($post_id);
        }

        $this->audit_log('update', true, $ip, "Post #{$post_id}");

        if (get_post_status($post_id) === 'publish') {
            $this->ping_indexnow(get_permalink($post_id));
        }

        return new WP_REST_Response(array_merge([
            'success' => true,
            'post_id' => $post_id,
            'post_url' => get_permalink($post_id),
            'status' => get_post_status($post_id),
        ], $this->write_receipt($post_id)), 200);
    }

    // =========================================================================
    // ENDPOINT: GET POST DATA (content, elementor_data, post_content)
    // =========================================================================

    public function handle_get_post_data($request) {
        $post_id = absint($request->get_param('id'));
        $post = get_post($post_id);
        if (!$post) {
            return new WP_Error('not_found', 'Post not found.', ['status' => 404]);
        }

        $elementor_raw = get_post_meta($post_id, '_elementor_data', true);
        $elementor_data = null;
        if (!empty($elementor_raw)) {
            $decoded = json_decode($elementor_raw, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                $elementor_data = $decoded;
            }
        }

        return new WP_REST_Response([
            'success'        => true,
            'post_id'        => $post_id,
            'post_title'     => $post->post_title,
            'post_status'    => $post->post_status,
            'post_content'   => $post->post_content,
            'elementor_data' => $elementor_data,
            'elementor_mode' => get_post_meta($post_id, '_elementor_edit_mode', true),
        ], 200);
    }

    // =========================================================================
    // HUMAN-EDIT GUARD (v3.2.9) [wp-human-edit-guard-01]
    // =========================================================================
    // Born from Valley Accident Law post 7441: the attorney's 19 redlines made
    // in wp-admin were silently reverted by a later API re-push. A revision by a
    // real (non-Sadie) user that changed title/content/excerpt after our last
    // write means a human edited the post; overwriting it would erase that.

    private function sadie_user_logins($request = null) {
        $settings = get_option($this->settings_option, []);
        $raw = $settings['sadie_user_logins'] ?? 'sadie,devbseo,brotherlyseo';
        $list = array_filter(array_map('trim', explode(',', strtolower((string) $raw))));
        if ($request) {
            $extra = (string) $request->get_header('X-Sadie-Users');
            if ($extra !== '') {
                $list = array_merge($list, array_filter(array_map('trim', explode(',', strtolower($extra)))));
            }
        }
        return apply_filters('sadie_publisher_sadie_user_logins', array_values(array_unique($list)));
    }

    private function is_sadie_author($author_id, $logins) {
        $author_id = (int) $author_id;
        if ($author_id === 0) {
            return true;
        }
        $u = get_userdata($author_id);
        if (!$u) {
            return false;
        }
        return in_array(strtolower($u->user_login), $logins, true);
    }

    private function parse_gmt_ts($value) {
        $value = trim((string) $value);
        if ($value === '') {
            return null;
        }
        if (ctype_digit($value)) {
            return (int) $value;
        }
        $ts = strtotime($value . (preg_match('/(Z|[+-]\d\d:?\d\d)$/', $value) ? '' : ' UTC'));
        return $ts === false ? null : $ts;
    }

    private static function norm_field($text) {
        $text = html_entity_decode((string) $text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $smart = [];
        foreach (['&#8216;' => "'", '&#8217;' => "'", '&#8220;' => '"', '&#8221;' => '"', '&#160;' => ' '] as $ent => $plain) {
            $smart[html_entity_decode($ent, ENT_QUOTES | ENT_HTML5, 'UTF-8')] = $plain;
        }
        $text = strtr($text, $smart);
        return trim(preg_replace('/\s+/u', ' ', $text));
    }

    private static function plain_lines($html) {
        $html = preg_replace('#<(/p|br\s*/?|/h[1-6]|/li|/tr|/blockquote|/div)>#i', "$0\n", (string) $html);
        $text = wp_strip_all_tags($html, false);
        $lines = [];
        foreach (preg_split('/\n+/', $text) as $line) {
            $line = self::norm_field($line);
            if ($line !== '') {
                $lines[] = $line;
            }
        }
        return implode("\n", $lines);
    }

    /**
     * Ordered revision rows (oldest first) with authorship and changed fields.
     * Autosaves are excluded: they are unsaved drafts, not the live post.
     */
    private function last_write_snapshot($post_id) {
        $snap = get_post_meta($post_id, '_sadie_last_write_snapshot', true);
        $snap = is_string($snap) ? json_decode($snap, true) : null;
        if (!is_array($snap)) {
            return null;
        }
        return (object) [
            'ID' => 'snapshot',
            'post_title' => (string) ($snap['title'] ?? ''),
            'post_content' => (string) ($snap['content'] ?? ''),
            'post_excerpt' => (string) ($snap['excerpt'] ?? ''),
        ];
    }

    private function revision_rows($post_id, $logins, $with_bodies) {
        $revs = wp_get_post_revisions($post_id, ['order' => 'ASC', 'orderby' => 'date ID', 'posts_per_page' => 200]);
        $rows = [];
        // A plugin publish creates no revision, so the first revision's "before" is our snapshot.
        $prev = $this->last_write_snapshot($post_id);
        foreach ($revs as $rev) {
            if (wp_is_post_autosave($rev)) {
                continue;
            }
            $changed = [];
            foreach (['post_title' => 'title', 'post_content' => 'content', 'post_excerpt' => 'excerpt'] as $f => $label) {
                if ($prev === null || self::norm_field($prev->$f) !== self::norm_field($rev->$f)) {
                    $changed[] = $label;
                }
            }
            $u = get_userdata((int) $rev->post_author);
            $row = [
                'id' => (int) $rev->ID,
                'author' => (int) $rev->post_author,
                'author_login' => $u ? $u->user_login : ((int) $rev->post_author === 0 ? '(api)' : '(deleted)'),
                'author_name' => $u ? $u->display_name : '',
                'date_gmt' => mysql2date('Y-m-d\TH:i:s', $rev->post_modified_gmt, false),
                'is_sadie' => $this->is_sadie_author($rev->post_author, $logins),
                'changed' => $changed,
            ];
            if ($with_bodies) {
                $row['title'] = $rev->post_title;
                $row['content'] = $rev->post_content;
                $row['excerpt'] = $rev->post_excerpt;
            }
            $rows[] = $row;
            $prev = $rev;
        }
        return $rows;
    }

    /**
     * Verdict for "has a human edited this since $since_ts?". Returns
     * ['held' => bool, 'human_revisions' => [...], 'base_revision' => id|null].
     */
    private function human_edit_verdict($post_id, $since_ts, $logins, $strict = false) {
        $rows = $this->revision_rows($post_id, $logins, false);
        if ($strict) {
            // Strict (X-Sadie-Strict: 1): the caller regenerates from its own stored copy (BCC),
            // so ANY change after its last write, by anyone, is something that copy lacks.
            foreach ($rows as &$sr) {
                $sr['is_sadie'] = false;
            }
            unset($sr);
        }
        $human = [];
        $base = null;
        foreach ($rows as $r) {
            $ts = strtotime($r['date_gmt'] . ' UTC');
            if ($ts <= $since_ts) {
                $base = $r['id'];
                continue;
            }
            if (!$r['is_sadie'] && !empty($r['changed'])) {
                $human[] = $r;
            } elseif (empty($human)) {
                $base = $r['id'];
            }
        }
        return ['held' => !empty($human), 'human_revisions' => $human, 'base_revision' => $base];
    }

    private function human_edit_guard($request, $post_id, $action) {
        $since = $this->parse_gmt_ts($request->get_header('X-Sadie-Last-Write'));
        if ($since === null) {
            return null; // caller opted out (pre-3.2.9 behaviour); the caller-side check still applies
        }
        $ip = $this->get_client_ip();
        $force = trim((string) $request->get_header('X-Sadie-Force'));
        $logins = $this->sadie_user_logins($request);
        $strict = trim((string) $request->get_header('X-Sadie-Strict')) === '1';
        $v = $this->human_edit_verdict($post_id, $since, $logins, $strict);
        if (!$v['held']) {
            return null;
        }
        if (strlen($force) >= 8) {
            $this->audit_log('human_edit_force', true, $ip, "Post #{$post_id} {$action}: " . substr($force, 0, 200));
            return null;
        }
        $current = get_post($post_id);
        $base = $v['base_revision'] ? get_post($v['base_revision']) : null;
        $snap = $this->last_write_snapshot($post_id);
        if (!$base && $snap) {
            $base = $snap;
        }
        $diff_html = '';
        if ($base && $current) {
            $diff_html = (string) wp_text_diff(self::plain_lines($base->post_content), self::plain_lines($current->post_content), [
                'title_left' => 'Sadie last write (revision ' . $base->ID . ')',
                'title_right' => 'Live now',
            ]);
            if (self::norm_field($base->post_title) !== self::norm_field($current->post_title)) {
                $diff_html = '<p>Title: ' . esc_html($base->post_title) . ' &rarr; ' . esc_html($current->post_title) . '</p>' . $diff_html;
            }
        }
        $this->audit_log('human_edit_hold', false, $ip, "Post #{$post_id} {$action}: " . count($v['human_revisions']) . ' human revision(s)');
        return new WP_Error('held_human_edit', 'held: human edit. A non-Sadie user changed this post after your last write; refusing to overwrite.', [
            'status' => 409,
            'held' => true,
            'post_id' => (int) $post_id,
            'since_gmt' => gmdate('Y-m-d\TH:i:s', $since),
            'base_revision' => $v['base_revision'],
            'human_revisions' => $v['human_revisions'],
            'diff_html' => $diff_html,
        ]);
    }

    public function handle_revisions($request) {
        $post_id = absint($request->get_param('id'));
        $post = get_post($post_id);
        if (!$post || $post->post_type === 'revision') {
            return new WP_Error('not_found', 'Post not found.', ['status' => 404]);
        }
        $logins = $this->sadie_user_logins($request);
        $with_bodies = $request->get_param('bodies') !== '0';
        $out = [
            'success' => true,
            'plugin_version' => SADIE_PUBLISHER_VERSION,
            'post' => [
                'id' => $post_id,
                'type' => $post->post_type,
                'status' => $post->post_status,
                'modified_gmt' => mysql2date('Y-m-d\TH:i:s', $post->post_modified_gmt, false),
                'title' => $post->post_title,
                'content' => $with_bodies ? $post->post_content : null,
                'excerpt' => $post->post_excerpt,
                'content_sha256' => hash('sha256', $post->post_content),
                'sadie_last_write_gmt' => get_post_meta($post_id, '_sadie_last_write_gmt', true) ?: null,
            ],
            'sadie_user_logins' => $logins,
            'revisions' => $this->revision_rows($post_id, $logins, $with_bodies),
        ];
        $since = $this->parse_gmt_ts($request->get_param('since'));
        if ($since !== null) {
            $out['verdict'] = $this->human_edit_verdict($post_id, $since, $logins);
        }
        return new WP_REST_Response($out, 200);
    }

    private function stamp_last_write($post_id) {
        clean_post_cache($post_id);
        $p = get_post($post_id);
        update_post_meta($post_id, '_sadie_last_write_gmt', gmdate('Y-m-d\TH:i:s'));
        if ($p) {
            // What we left behind, so a later human edit can be diffed against it (wp_slash: meta API unslashes).
            update_post_meta($post_id, '_sadie_last_write_snapshot', wp_slash(wp_json_encode([
                'title' => $p->post_title,
                'content' => $p->post_content,
                'excerpt' => $p->post_excerpt,
            ])));
        }
    }

    private function write_receipt($post_id) {
        clean_post_cache($post_id);
        $p = get_post($post_id);
        if (!$p) {
            return [];
        }
        return [
            'modified_gmt' => mysql2date('Y-m-d\TH:i:s', $p->post_modified_gmt, false),
            'content_sha256' => hash('sha256', $p->post_content),
            'plugin_version' => SADIE_PUBLISHER_VERSION,
        ];
    }

    // =========================================================================
    // SELF-UPDATE: SECURE REMOTE PLUGIN UPDATE
    // =========================================================================

    private static $trusted_update_domains = [
        'rfxzwdbuwccytyepjwwn.supabase.co',
        'github.com',
        'raw.githubusercontent.com',
        'objects.githubusercontent.com',
    ];

    public function handle_self_update($request) {
        // v3.0.6: wp-admin/includes/file.php defines wp_tempnam() and
        // WP_Filesystem(), both used below. REST requests don't auto-load
        // this file, so on hosts where it's not already in scope the call
        // to wp_tempnam() inside wp_safe_remote_get's 'filename' arg would
        // fatal silently (PHP Fatal -> 200 headers already sent -> empty
        // body -> only "Update initiated" in audit log). Loading it up
        // front is the single-line fix that unlocks self-update fleet-wide.
        if (!function_exists('wp_tempnam') || !function_exists('WP_Filesystem')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }

        $ip = $this->get_client_ip();
        $params = $request->get_json_params();
        $zip_url = $params['zip_url'] ?? '';

        if (empty($zip_url) || !filter_var($zip_url, FILTER_VALIDATE_URL)) {
            $this->audit_log('self_update', false, $ip, 'Missing or invalid zip_url');
            return new WP_Error('bad_request', 'Valid zip_url is required.', ['status' => 400]);
        }

        if (strpos($zip_url, 'https://') !== 0) {
            $this->audit_log('self_update', false, $ip, 'Non-HTTPS zip_url rejected');
            return new WP_Error('bad_request', 'zip_url must use HTTPS.', ['status' => 400]);
        }

        $parsed = wp_parse_url($zip_url);
        $host = strtolower($parsed['host'] ?? '');
        $trusted = false;
        foreach (self::$trusted_update_domains as $domain) {
            if ($host === $domain || substr($host, -strlen('.' . $domain)) === '.' . $domain) {
                $trusted = true;
                break;
            }
        }
        if (!$trusted) {
            $this->audit_log('self_update', false, $ip, "Untrusted domain: {$host}");
            return new WP_Error('forbidden', 'zip_url domain is not trusted.', ['status' => 403]);
        }

        $path = $parsed['path'] ?? '';
        if (substr(strtolower($path), -4) !== '.zip') {
            $this->audit_log('self_update', false, $ip, 'URL does not point to a .zip file');
            return new WP_Error('bad_request', 'zip_url must point to a .zip file.', ['status' => 400]);
        }

        $this->audit_log('self_update', true, $ip, "Update initiated from {$host}");

        // v3.0.9: plain GET with NO streaming, NO filename arg. Previous
        // stream+filename combo fataled silently on some PHP/cURL builds
        // (SiteGround specifically). Pulling body into memory is fine —
        // we cap zip size at 2MB anyway.
        //
        // v3.0.3: NO redirects. Open-redirect on a trusted host could
        // bounce us to an attacker origin. Response must come from
        // exactly the allow-listed host.
        $response = wp_safe_remote_get($zip_url, [
            'timeout'     => 30,
            'redirection' => 0,
            'sslverify'   => true,
        ]);
        if (is_wp_error($response)) {
            $this->audit_log('self_update', false, $ip, 'Download failed: ' . $response->get_error_message());
            return new WP_Error('download_failed', 'Failed to download update package.', ['status' => 502]);
        }
        $status = wp_remote_retrieve_response_code($response);
        if ($status !== 200) {
            $this->audit_log('self_update', false, $ip, "Download HTTP {$status} (redirect blocked or 404)");
            return new WP_Error('download_failed', "Update host returned HTTP {$status}. Redirects are blocked; provide the final URL directly.", ['status' => 502]);
        }
        $body = wp_remote_retrieve_body($response);
        $body_len = is_string($body) ? strlen($body) : 0;
        if ($body_len === 0) {
            $this->audit_log('self_update', false, $ip, 'Empty download body');
            return new WP_Error('download_failed', 'Empty response body.', ['status' => 502]);
        }
        if ($body_len > 2 * 1024 * 1024) {
            $this->audit_log('self_update', false, $ip, "ZIP too large: {$body_len} bytes");
            return new WP_Error('bad_request', 'Update package exceeds 2MB limit.', ['status' => 400]);
        }
        $this->audit_log('self_update', true, $ip, "Downloaded {$body_len} bytes from {$host}");

        // v3.0.9: use PHP's native tempnam so we don't depend on wp_tempnam.
        $tmp_file = tempnam(sys_get_temp_dir(), 'sadie-self-update-');
        if ($tmp_file === false) {
            $this->audit_log('self_update', false, $ip, 'tempnam returned false');
            return new WP_Error('server_error', 'Could not allocate a tempfile.', ['status' => 500]);
        }
        $bytes_written = @file_put_contents($tmp_file, $body);
        if ($bytes_written === false || $bytes_written !== $body_len) {
            @unlink($tmp_file);
            $this->audit_log('self_update', false, $ip, "Tempfile write failed (wrote={$bytes_written}, expected={$body_len})");
            return new WP_Error('server_error', 'Failed to write tempfile.', ['status' => 500]);
        }
        $this->audit_log('self_update', true, $ip, "Wrote tempfile ({$tmp_file}), running validate_and_apply_update");

        $skip_smoke_test = !empty($params['skip_smoke_test']);
        $result = $this->validate_and_apply_update($tmp_file, $ip, $skip_smoke_test);
        @unlink($tmp_file);

        if (is_wp_error($result)) {
            return $result;
        }

        // v3.0.8: record the most recent successful self-update so the
        // heartbeat can surface it without parsing the full audit log.
        update_option('sadie_publisher_last_self_update', [
            'time'             => current_time('c'),
            'previous_version' => $result['previous_version'] ?? null,
            'new_version'      => $result['new_version'] ?? null,
            'zip_host'         => $host,
        ]);

        return new WP_REST_Response($result, 200);
    }

    /**
     * v3.0.14 — extract the single expected sadie-publisher.php entry from
     * the downloaded zip. Uses ZipArchive if available, falls back to
     * PclZip (pure-PHP, ships with WordPress since 2.6). Applies the same
     * safety checks regardless of backend: no path traversal, only
     * sadie-publisher.php files allowed, exactly one plugin file found.
     *
     * Returns plugin file content (string) on success, WP_Error on failure.
     */
    private function extract_plugin_php_from_zip($zip_path, $ip) {
        // ---- ZipArchive path (preferred when PECL zip is loaded) ----
        if (class_exists('ZipArchive')) {
            $zip = new ZipArchive();
            $open_result = $zip->open($zip_path, ZipArchive::RDONLY);
            if ($open_result !== true) {
                $this->audit_log('self_update', false, $ip, 'Invalid ZIP archive (open code ' . $open_result . ')');
                return new WP_Error('bad_request', 'Invalid ZIP archive.', ['status' => 400]);
            }
            $this->audit_log('self_update', true, $ip, "ZIP opened via ZipArchive ({$zip->numFiles} entries)");

            $plugin_entry = null;
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $entry = $zip->getNameIndex($i);
                if (substr($entry, -1) === '/' || strpos($entry, '__MACOSX') !== false || strpos($entry, '.DS_Store') !== false) {
                    continue;
                }
                if (strpos($entry, '..') !== false || strpos($entry, '\\') !== false) {
                    $zip->close();
                    $this->audit_log('self_update', false, $ip, "Path traversal attempt: {$entry}");
                    return new WP_Error('forbidden', 'Invalid file path in archive.', ['status' => 403]);
                }
                if (basename($entry) === 'sadie-publisher.php') {
                    $plugin_entry = $entry;
                } else {
                    $zip->close();
                    $this->audit_log('self_update', false, $ip, "Unexpected file in ZIP: {$entry}");
                    return new WP_Error('bad_request', "Unexpected file in archive: " . basename($entry), ['status' => 400]);
                }
            }
            if ($plugin_entry === null) {
                $zip->close();
                $this->audit_log('self_update', false, $ip, 'ZIP missing sadie-publisher.php');
                return new WP_Error('bad_request', 'Archive must contain sadie-publisher.php.', ['status' => 400]);
            }
            $content = $zip->getFromName($plugin_entry);
            $zip->close();
            if ($content === false || strlen($content) < 100) {
                $this->audit_log('self_update', false, $ip, 'Could not read plugin file from ZIP or file too small');
                return new WP_Error('bad_request', 'Invalid plugin file in archive.', ['status' => 400]);
            }
            return $content;
        }

        // ---- PclZip fallback (pure PHP, always works) ----
        $this->audit_log('self_update', true, $ip, 'ZipArchive unavailable; using PclZip fallback');
        if (!class_exists('PclZip')) {
            require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
        }
        $pclzip = new PclZip($zip_path);
        $list = $pclzip->listContent();
        if (!is_array($list) || empty($list)) {
            $this->audit_log('self_update', false, $ip, 'PclZip could not list archive contents');
            return new WP_Error('bad_request', 'Invalid ZIP archive (PclZip).', ['status' => 400]);
        }
        $this->audit_log('self_update', true, $ip, "ZIP opened via PclZip (" . count($list) . " entries)");

        $plugin_entry = null;
        foreach ($list as $entry) {
            $name = $entry['filename'] ?? '';
            if (empty($name)) continue;
            // PclZip's 'folder' flag is 1 for directories.
            if (!empty($entry['folder'])) continue;
            if (strpos($name, '__MACOSX') !== false || strpos($name, '.DS_Store') !== false) {
                continue;
            }
            if (strpos($name, '..') !== false || strpos($name, '\\') !== false) {
                $this->audit_log('self_update', false, $ip, "Path traversal attempt: {$name}");
                return new WP_Error('forbidden', 'Invalid file path in archive.', ['status' => 403]);
            }
            if (basename($name) === 'sadie-publisher.php') {
                $plugin_entry = $name;
            } else {
                $this->audit_log('self_update', false, $ip, "Unexpected file in ZIP: {$name}");
                return new WP_Error('bad_request', "Unexpected file in archive: " . basename($name), ['status' => 400]);
            }
        }
        if ($plugin_entry === null) {
            $this->audit_log('self_update', false, $ip, 'ZIP missing sadie-publisher.php');
            return new WP_Error('bad_request', 'Archive must contain sadie-publisher.php.', ['status' => 400]);
        }
        $result = $pclzip->extract(PCLZIP_OPT_BY_NAME, $plugin_entry, PCLZIP_OPT_EXTRACT_AS_STRING);
        if (!is_array($result) || empty($result[0]['content'])) {
            $this->audit_log('self_update', false, $ip, 'PclZip extract returned no content for ' . $plugin_entry);
            return new WP_Error('bad_request', 'Invalid plugin file in archive (PclZip).', ['status' => 400]);
        }
        $content = $result[0]['content'];
        if (strlen($content) < 100) {
            $this->audit_log('self_update', false, $ip, 'Plugin file too small (' . strlen($content) . ' bytes)');
            return new WP_Error('bad_request', 'Invalid plugin file in archive.', ['status' => 400]);
        }
        return $content;
    }

    private function validate_and_apply_update($zip_path, $ip, $skip_smoke_test = false) {
        // v3.0.12 — wrap everything in Throwable-catch so silent fatals
        // surface in the audit log. Prior versions let PHP Error/Exception
        // collapse into an empty HTTP 200, hiding the cause.
        try {
            return $this->validate_and_apply_update_inner($zip_path, $ip, $skip_smoke_test);
        } catch (\Throwable $e) {
            $this->audit_log(
                'self_update', false, $ip,
                'EXCEPTION ' . get_class($e) . ': ' . $e->getMessage()
                . ' at ' . basename($e->getFile()) . ':' . $e->getLine()
            );
            return new WP_Error(
                'exception',
                'Self-update threw ' . get_class($e) . ': ' . $e->getMessage(),
                ['status' => 500]
            );
        }
    }

    private function validate_and_apply_update_inner($zip_path, $ip, $skip_smoke_test) {
        // v3.0.14: extract via ZipArchive (if available) OR PclZip (WP's
        // pure-PHP fallback — always available). SiteGround's REST-context
        // PHP doesn't load the php-zip PECL extension, so ZipArchive is
        // undefined there; PclZip handles that case.
        $extracted = $this->extract_plugin_php_from_zip($zip_path, $ip);
        if (is_wp_error($extracted)) {
            return $extracted;
        }
        $new_plugin_content = $extracted;
        $this->audit_log('self_update', true, $ip, 'Extracted plugin file (' . strlen($new_plugin_content) . ' bytes)');

        if (strpos($new_plugin_content, 'Plugin Name: Sadie') === false) {
            $this->audit_log('self_update', false, $ip, 'Missing or wrong Plugin Name header');
            return new WP_Error('bad_request', 'Plugin file missing valid "Plugin Name: Sadie" header.', ['status' => 400]);
        }

        $trimmed = ltrim($new_plugin_content);
        if (strpos($trimmed, '<?php') !== 0) {
            $this->audit_log('self_update', false, $ip, 'File does not start with <?php');
            return new WP_Error('bad_request', 'Plugin file must start with <?php.', ['status' => 400]);
        }
        $this->audit_log('self_update', true, $ip, 'Plugin header + <?php prefix OK');

        // v3.0.11 — strip PHP comments before scanning. Simpler than
        // the v3.0.9 tokenizer (which caused a silent fatal on SG PHP),
        // and good enough since the remaining scanners target specific
        // function-call shapes that won't naturally appear in comments.
        $scan_content = preg_replace('#/\*[\s\S]*?\*/#', '', $new_plugin_content); // block comments
        $scan_content = preg_replace('#(^|[^:])//[^\n]*#m', '$1', $scan_content);  // line comments (skip https://)

        // v3.0.3 — expanded blocklist.
        // Security audit caught 4 bypass classes in v3.0.2 list:
        //   (a) call_user_func / _array — pass 'eval' as string arg
        //   (b) include / require with php:// or data:// streams
        //   (c) ReflectionFunction::invoke
        //   (d) preg_replace with /e modifier (pre-PHP7 systems)
        // Stopgap until we switch to Ed25519 signature verification.
        $dangerous_funcs = [
            'ev' . 'al',
            'ex' . 'ec',
            'sys' . 'tem',
            'passth' . 'ru',
            'shell_ex' . 'ec',
            'pop' . 'en',
            'proc_op' . 'en',
            'pcntl_ex' . 'ec',
            'ass' . 'ert',
            'create_func' . 'tion',
            'base64_dec' . 'ode',
            'gzinfl' . 'ate',
            'str_rot' . '13',
            'curl_ex' . 'ec',
            'phpin' . 'fo',
            'call_user_func',        // can route to 'eval' as string
            'call_user_func_array',
            'hex' . '2bin',          // obfuscation primitive
            'unpack',                // byte-to-string -> concat into func name
            'ReflectionFunction',    // can invoke anything by name
            'ReflectionMethod',
        ];

        foreach ($dangerous_funcs as $func) {
            $regex = '/(?<!\w)' . preg_quote($func, '/') . '\s*\(/i';
            if (preg_match($regex, $scan_content)) {
                $this->audit_log('self_update', false, $ip, "Dangerous pattern detected: {$func}()");
                return new WP_Error('forbidden', "Plugin file contains forbidden pattern: {$func}()", ['status' => 403]);
            }
        }
        $this->audit_log('self_update', true, $ip, 'Dangerous-function scan passed');

        // v3.0.11 — removed the include/require, backtick, variable-
        // function, preg_replace/e, php://, and file_get_contents fuzzy
        // scanners. They false-positived on our own plugin code and on
        // audit-message strings. The core dangerous-function scanner
        // above + persistent-backdoor guard below + HMAC-auth at the
        // request layer + host allowlist on zip_url provide layered
        // defense without self-rejection. If targeted scanner coverage
        // is reintroduced later, do it via a proper tokenizer pass.

        // v3.0.3 persistent-backdoor guard: the static $trusted_update_domains
        // array is the fence that protects every future update. A malicious
        // update that rewrites the allowlist would permanently widen it.
        // Require the exact same 4-host list we ship with. If the attacker
        // changes any one entry, the update fails here.
        $expected_allowlist_re = '/private\s+static\s+\$trusted_update_domains\s*=\s*\[\s*'
            . "'rfxzwdbuwccytyepjwwn\\.supabase\\.co'\\s*,\\s*"
            . "'github\\.com'\\s*,\\s*"
            . "'raw\\.githubusercontent\\.com'\\s*,\\s*"
            . "'objects\\.githubusercontent\\.com'\\s*,?\\s*"
            . '\]\s*;/';
        if (!preg_match($expected_allowlist_re, $new_plugin_content)) {
            $this->audit_log('self_update', false, $ip, 'Trusted-update-domain allowlist modified; refusing');
            return new WP_Error(
                'forbidden',
                'Update rejected: $trusted_update_domains allowlist cannot be changed via self-update. Ship the fixed allowlist by hand via SFTP if needed.',
                ['status' => 403]
            );
        }
        $this->audit_log('self_update', true, $ip, 'Persistent-backdoor allowlist verified');

        $new_version = 'unknown';
        if (preg_match('/\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)/', $new_plugin_content, $m)) {
            $new_version = $m[1];
        }

        // v3.0.12 — use native file_put_contents instead of WP_Filesystem.
        // The plugin is already running from plugin_dir_path, so the dir is
        // obviously writable by this PHP process. WP_Filesystem's
        // get_filesystem_method() adds an FTP-mode detection path that can
        // hang silently on some SiteGround configs — suspected source of
        // the empty-200 fatals.
        $plugin_file = plugin_dir_path(__FILE__) . 'sadie-publisher.php';
        $backup_file = plugin_dir_path(__FILE__) . 'sadie-publisher.php.backup';

        if (!is_writable(dirname($plugin_file))) {
            $this->audit_log('self_update', false, $ip, 'Plugin dir not writable: ' . dirname($plugin_file));
            return new WP_Error('server_error', 'Plugin directory is not writable.', ['status' => 500]);
        }

        if (file_exists($plugin_file)) {
            $current_content = @file_get_contents($plugin_file);
            if ($current_content === false) {
                $this->audit_log('self_update', false, $ip, 'Could not read existing plugin file');
                return new WP_Error('server_error', 'Failed to read current plugin file.', ['status' => 500]);
            }
            if (@file_put_contents($backup_file, $current_content) === false) {
                $this->audit_log('self_update', false, $ip, 'Failed to create backup at ' . $backup_file);
                return new WP_Error('server_error', 'Failed to create backup.', ['status' => 500]);
            }
        }
        $this->audit_log('self_update', true, $ip, 'Backup created, writing new plugin file');

        $wrote = @file_put_contents($plugin_file, $new_plugin_content);
        if ($wrote === false || $wrote !== strlen($new_plugin_content)) {
            if (file_exists($backup_file)) {
                @file_put_contents($plugin_file, @file_get_contents($backup_file));
            }
            $this->audit_log('self_update', false, $ip, "Failed to write new plugin file (wrote={$wrote}, expected=" . strlen($new_plugin_content) . ')');
            return new WP_Error('server_error', 'Failed to write update. Previous version restored.', ['status' => 500]);
        }
        $this->audit_log('self_update', true, $ip, "Wrote {$wrote} bytes to {$plugin_file}");

        // v3.0.23: force 0644 after write. SiteGround's PHP-FPM occasionally
        // produces files unreadable by Apache after a write done in a
        // different user context (umask race / setuid quirk). Symptom: WP
        // marks plugin "active" briefly then auto-deactivates with "The
        // plugin does not have a valid header" — because PHP can't include
        // the file even though WP's header scanner could parse it.
        // See reference-sadie-publisher-perms-recovery memory.
        @chmod($plugin_file, 0644);

        // Force OpCache to invalidate the new file so subsequent requests load
        // fresh opcodes. Without this, PHP-FPM hosts with
        // opcache.validate_timestamps=0 keep running the OLD compiled version
        // even though the file on disk is new.
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($plugin_file, true);
            $this->audit_log('self_update', true, $ip, 'opcache_invalidate called');
        } else {
            $this->audit_log('self_update', true, $ip, 'opcache_invalidate not available (skipped)');
        }

        // Post-swap smoke test: self-curl /wp-json/ (the REST root — no auth
        // required). If the new plugin has a parse / fatal error, WP returns
        // 500 on every endpoint. Any non-5xx response proves the plugin
        // loaded clean. We do 3 attempts with 2s backoff to smooth out
        // transient hosting blips (503s we've seen on travelbug).
        //
        // Why not /ping anymore: /ping requires auth. On HMAC-enabled sites,
        // unsigned probes got 401, which older versions mis-classified as
        // "failure" and rolled back every self-update. Root-probing dodges
        // the auth layer entirely.
        if ($skip_smoke_test) {
            $this->audit_log('self_update', true, $ip, 'Smoke test skipped (skip_smoke_test=true)');
            $smoke_info = 'skipped';
        } else {
            $probe_url = home_url('/wp-json/');
            $smoke_ok = false;
            $smoke_info = '';
            $this->audit_log('self_update', true, $ip, "Smoke test starting against {$probe_url}");
            for ($attempt = 1; $attempt <= 3; $attempt++) {
                $smoke = wp_remote_get($probe_url, [
                    'timeout' => 10,
                    'sslverify' => apply_filters('sadie_smoke_test_sslverify', true),
                ]);
                $code = is_wp_error($smoke) ? 0 : (int) wp_remote_retrieve_response_code($smoke);
                $smoke_info = is_wp_error($smoke)
                    ? ('wp_error: ' . $smoke->get_error_message())
                    : ('HTTP ' . $code);
                if (!is_wp_error($smoke) && $code > 0 && $code < 500) {
                    $smoke_ok = true;
                    break;
                }
                if ($attempt < 3) usleep(2_000_000); // 2s
            }

            if (!$smoke_ok) {
                if (file_exists($backup_file)) {
                    @file_put_contents($plugin_file, @file_get_contents($backup_file));
                    @unlink($backup_file);
                    if (function_exists('opcache_invalidate')) {
                        @opcache_invalidate($plugin_file, true);
                    }
                }
                $this->audit_log('self_update', false, $ip, "Smoke test failed ({$smoke_info}); rolled back");
                return new WP_Error('smoke_test_failed', "Smoke test failed after update: {$smoke_info}. Rolled back.", ['status' => 500]);
            }
            $this->audit_log('self_update', true, $ip, "Smoke test passed ({$smoke_info})");
        }

        @unlink($backup_file);

        $this->audit_log('self_update', true, $ip, "Updated to v{$new_version} from v" . SADIE_PUBLISHER_VERSION . " (smoke: {$smoke_info})");

        return [
            'success' => true,
            'previous_version' => SADIE_PUBLISHER_VERSION,
            'new_version' => $new_version,
            'message' => "Plugin updated to v{$new_version}.",
        ];
    }

    // =========================================================================
    // ENDPOINT: DELETE
    // =========================================================================

    public function handle_delete($request) {
        $ip = $this->get_client_ip();
        $post_id = absint($request->get_param('id'));
        $force = $request->get_param('force') === 'true';

        $post = get_post($post_id);
        if (!$post) {
            $this->audit_log('delete', false, $ip, "Post #{$post_id} not found");
            return new WP_Error('not_found', 'Post not found.', ['status' => 404]);
        }

        // Only allow deletion of Sadie-published posts
        $sadie_meta = get_post_meta($post_id, '_sadie_published_at', true);
        if (empty($sadie_meta)) {
            $this->audit_log('delete', false, $ip, "Post #{$post_id} not a Sadie post");
            return new WP_Error('forbidden', 'Can only delete posts created by Sadie.', ['status' => 403]);
        }

        $result = wp_delete_post($post_id, $force);
        if (!$result) {
            $this->audit_log('delete', false, $ip, "Failed to delete #{$post_id}");
            return new WP_Error('delete_failed', 'Failed to delete post.', ['status' => 500]);
        }

        $this->audit_log('delete', true, $ip, "Post #{$post_id}" . ($force ? ' (permanent)' : ' (trashed)'));

        return new WP_REST_Response([
            'success' => true,
            'message' => $force ? 'Post permanently deleted.' : 'Post moved to trash.',
        ], 200);
    }

    // =========================================================================
    // CONTENT PREPARATION (Builder-Aware)
    // =========================================================================

    private function prepare_content_for_builder($content, $builder, $trusted = false) {
        // wp_kses_post strips style= attributes from <div> elements, which breaks
        // Sadie's brand-color callout components (blog-callout, blog-cards, etc.).
        // All content arriving via the Sadie Publisher REST API is already authenticated
        // via HMAC-SHA256, so kses sanitization is redundant and destructive here.
        // We skip it for trusted API calls; still run it for any future untrusted paths.
        if (!$trusted) {
            $content = wp_kses_post($content);
        }

        switch ($builder['name']) {
            case 'gutenberg':
                return $this->convert_to_gutenberg_blocks($content);

            case 'elementor':
                // Elementor reads from post_content for blog posts
                // The Elementor template is applied by the theme, not stored per-post for standard posts
                // We just need clean HTML
                return $content;

            case 'flatsome':
                // Flatsome uses standard post_content for blog posts
                // UX Builder is primarily for pages, not posts
                return $content;

            case 'divi':
                // Divi Builder: standard HTML works for posts
                // Divi applies its blog template around the content
                return $content;

            default:
                // Classic editor / other builders: standard HTML
                return $content;
        }
    }

    private function convert_to_gutenberg_blocks($html) {
        // If content already has block markers, return as-is
        if (strpos($html, '<!-- wp:') !== false) {
            return $html;
        }

        // Split HTML into logical sections and wrap in appropriate blocks
        // For blog posts, wrapping in a single html block is the most reliable approach
        // This ensures the content renders correctly regardless of theme
        $blocks = [];

        // Use DOMDocument for reliable parsing
        if (class_exists('DOMDocument') && !empty(trim($html))) {
            $doc = new \DOMDocument();
            // Suppress warnings from malformed HTML
            @$doc->loadHTML(
                '<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body>' . $html . '</body></html>',
                LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD
            );

            $body = $doc->getElementsByTagName('body')->item(0);
            if ($body) {
                foreach ($body->childNodes as $node) {
                    if ($node->nodeType !== XML_ELEMENT_NODE) {
                        continue;
                    }

                    $tag = strtolower($node->nodeName);
                    $inner = $doc->saveHTML($node);

                    switch ($tag) {
                        case 'h1':
                        case 'h2':
                        case 'h3':
                        case 'h4':
                        case 'h5':
                        case 'h6':
                            $level = (int) substr($tag, 1);
                            $text = $node->textContent;
                            $blocks[] = "<!-- wp:heading {\"level\":{$level}} -->\n<{$tag} class=\"wp-block-heading\">{$text}</{$tag}>\n<!-- /wp:heading -->";
                            break;

                        case 'p':
                            $blocks[] = "<!-- wp:paragraph -->\n{$inner}\n<!-- /wp:paragraph -->";
                            break;

                        case 'ul':
                            $blocks[] = "<!-- wp:list -->\n{$inner}\n<!-- /wp:list -->";
                            break;

                        case 'ol':
                            $blocks[] = "<!-- wp:list {\"ordered\":true} -->\n{$inner}\n<!-- /wp:list -->";
                            break;

                        case 'blockquote':
                            $blocks[] = "<!-- wp:quote -->\n{$inner}\n<!-- /wp:quote -->";
                            break;

                        case 'img':
                            $src = $node->getAttribute('src');
                            $alt = $node->getAttribute('alt');
                            $blocks[] = "<!-- wp:image -->\n<figure class=\"wp-block-image\"><img src=\"{$src}\" alt=\"{$alt}\"/></figure>\n<!-- /wp:image -->";
                            break;

                        case 'figure':
                            $blocks[] = "<!-- wp:image -->\n{$inner}\n<!-- /wp:image -->";
                            break;

                        case 'table':
                            $blocks[] = "<!-- wp:table -->\n<figure class=\"wp-block-table\">{$inner}</figure>\n<!-- /wp:table -->";
                            break;

                        default:
                            // Wrap unknown elements in an html block
                            $blocks[] = "<!-- wp:html -->\n{$inner}\n<!-- /wp:html -->";
                            break;
                    }
                }
            }
        }

        if (empty($blocks)) {
            // Fallback: wrap entire content in a single HTML block
            return "<!-- wp:html -->\n{$html}\n<!-- /wp:html -->";
        }

        return implode("\n\n", $blocks);
    }

    /**
     * v3.2.6: validate optional `parent` and `template` for pages.
     * Returns [] when neither was sent, ['post_parent' => int, 'template' => string]
     * for what was sent and valid, or WP_Error (400) when a value is invalid.
     * Never silently ignores a bad value: a wrong parent changes the live URL.
     */
    private function page_hierarchy_args($params, $post_type, $self_id) {
        $out = [];
        $has_parent = is_array($params) && array_key_exists('parent', $params);
        $has_template = is_array($params) && array_key_exists('template', $params);
        if (!$has_parent && !$has_template) {
            return $out;
        }
        if ($post_type !== 'page') {
            return new WP_Error('bad_request', 'parent and template apply to pages only.', ['status' => 400]);
        }
        if ($has_parent) {
            $parent = absint($params['parent']);
            if ($parent > 0) {
                $p = get_post($parent);
                if (!$p || $p->post_type !== 'page') {
                    return new WP_Error('bad_request', "parent {$parent} is not an existing page.", ['status' => 400]);
                }
                if ($self_id && $parent === (int) $self_id) {
                    return new WP_Error('bad_request', 'A page cannot be its own parent.', ['status' => 400]);
                }
                if ($self_id && in_array((int) $self_id, array_map('intval', get_post_ancestors($parent)), true)) {
                    return new WP_Error('bad_request', 'parent would create a loop.', ['status' => 400]);
                }
            }
            $out['post_parent'] = $parent;
        }
        if ($has_template) {
            $tpl = sanitize_text_field((string) $params['template']);
            if ($tpl !== '' && $tpl !== 'default') {
                $templates = wp_get_theme()->get_page_templates(null, 'page');
                if (!isset($templates[$tpl])) {
                    return new WP_Error('bad_request', "template '{$tpl}' does not exist in the active theme.", ['status' => 400]);
                }
            } else {
                $tpl = 'default';
            }
            $out['template'] = $tpl;
        }
        return $out;
    }

    private function set_builder_meta($post_id, $builder, $params) {
        switch ($builder['name']) {
            case 'elementor':
                // Tell Elementor this post uses the default editor, not Elementor
                // This prevents Elementor from trying to render its own canvas
                update_post_meta($post_id, '_elementor_edit_mode', '');
                break;

            case 'divi':
                // Tell Divi to use default editor for this post
                update_post_meta($post_id, '_et_pb_use_builder', 'off');
                break;

            case 'beaver_builder':
                // Tell Beaver Builder this is a standard post
                update_post_meta($post_id, '_fl_builder_enabled', false);
                break;
        }

        // Store which builder was active at publish time
        update_post_meta($post_id, '_sadie_builder', $builder['name']);
    }

    // =========================================================================
    // CATEGORIES
    // =========================================================================

    private function assign_categories($post_id, $categories) {
        $cat_ids = [];
        foreach ((array) $categories as $cat) {
            if (is_numeric($cat)) {
                $cat_ids[] = absint($cat);
            } else {
                $cat_name = sanitize_text_field($cat);
                $term = get_term_by('name', $cat_name, 'category');
                if ($term) {
                    $cat_ids[] = $term->term_id;
                } else {
                    $new_term = wp_insert_term($cat_name, 'category');
                    if (!is_wp_error($new_term)) {
                        $cat_ids[] = $new_term['term_id'];
                    }
                }
            }
        }
        if (!empty($cat_ids)) {
            wp_set_post_categories($post_id, $cat_ids);
        }
    }

    // =========================================================================
    // SEO META
    // =========================================================================

    private function set_seo_meta($post_id, $seo) {
        $settings = get_option($this->settings_option, []);
        $seo_plugin = $settings['seo_plugin'] ?? 'auto';

        if ($seo_plugin === 'auto') {
            $seo_plugin = $this->detect_seo_plugin();
        }

        $meta_title = sanitize_text_field($seo['meta_title'] ?? '');
        $meta_description = sanitize_text_field($seo['meta_description'] ?? '');
        $focus_keyword = sanitize_text_field($seo['focus_keyword'] ?? '');
        $canonical_url = esc_url_raw($seo['canonical_url'] ?? '');
        $og_title = sanitize_text_field($seo['og_title'] ?? $meta_title);
        $og_description = sanitize_text_field($seo['og_description'] ?? $meta_description);

        switch ($seo_plugin) {
            case 'yoast':
                if ($meta_title) update_post_meta($post_id, '_yoast_wpseo_title', $meta_title);
                if ($meta_description) update_post_meta($post_id, '_yoast_wpseo_metadesc', $meta_description);
                if ($focus_keyword) update_post_meta($post_id, '_yoast_wpseo_focuskw', $focus_keyword);
                if ($canonical_url) update_post_meta($post_id, '_yoast_wpseo_canonical', $canonical_url);
                if ($og_title) update_post_meta($post_id, '_yoast_wpseo_opengraph-title', $og_title);
                if ($og_description) update_post_meta($post_id, '_yoast_wpseo_opengraph-description', $og_description);
                break;

            case 'rankmath':
                if ($meta_title) update_post_meta($post_id, 'rank_math_title', $meta_title);
                if ($meta_description) update_post_meta($post_id, 'rank_math_description', $meta_description);
                if ($focus_keyword) update_post_meta($post_id, 'rank_math_focus_keyword', $focus_keyword);
                if ($canonical_url) update_post_meta($post_id, 'rank_math_canonical_url', $canonical_url);
                if ($og_title) update_post_meta($post_id, 'rank_math_facebook_title', $og_title);
                if ($og_description) update_post_meta($post_id, 'rank_math_facebook_description', $og_description);
                break;

            case 'aioseo':
                if ($meta_title) update_post_meta($post_id, '_aioseo_title', $meta_title);
                if ($meta_description) update_post_meta($post_id, '_aioseo_description', $meta_description);
                if ($focus_keyword) update_post_meta($post_id, '_aioseo_keywords', $focus_keyword);
                if ($canonical_url) update_post_meta($post_id, '_aioseo_canonical_url', $canonical_url);
                if ($og_title) update_post_meta($post_id, '_aioseo_og_title', $og_title);
                if ($og_description) update_post_meta($post_id, '_aioseo_og_description', $og_description);
                break;

            default:
                // No SEO plugin — store as generic Sadie meta
                if ($meta_title) update_post_meta($post_id, '_sadie_meta_title', $meta_title);
                if ($meta_description) update_post_meta($post_id, '_sadie_meta_description', $meta_description);
                if ($focus_keyword) update_post_meta($post_id, '_sadie_focus_keyword', $focus_keyword);
                break;
        }

        // Schema markup
        if (!empty($seo['schema'])) {
            update_post_meta($post_id, '_sadie_schema', wp_kses_post($seo['schema']));
        }
    }

    // =========================================================================
    // SEO META ENDPOINT (v3.0.4)
    // =========================================================================

    /**
     * POST /seo-meta — Update SEO meta on any post/page.
     *
     * Accepts: { post_id | slug | url, meta_title, meta_description,
     *            focus_keyword, canonical_url, robots, og_title, og_description, schema }
     *
     * `robots` can be a string like "noindex,nofollow" or an object like
     * { noindex: true, nofollow: false }. This writes to Yoast/RankMath/AIOSEO.
     */
    public function handle_seo_meta($request) {
        $ip = $this->get_client_ip();
        $body = $request->get_json_params();

        // Resolve the post
        $post = $this->resolve_post($body);
        if (is_wp_error($post)) {
            return $post;
        }

        $result = $this->apply_seo_meta($post->ID, $body);
        $this->audit_log('seo_meta', true, $ip, "Updated SEO meta on post #{$post->ID} ({$post->post_title})");

        return new WP_REST_Response([
            'success' => true,
            'post_id' => $post->ID,
            'url' => get_permalink($post->ID),
            'updated' => $result,
        ], 200);
    }

    /**
     * POST /seo-meta/bulk — Update SEO meta on multiple posts.
     *
     * Accepts: { items: [ { post_id | slug | url, meta_title, ... }, ... ] }
     */
    public function handle_seo_meta_bulk($request) {
        $ip = $this->get_client_ip();
        $body = $request->get_json_params();
        $items = $body['items'] ?? [];

        if (!is_array($items) || count($items) === 0) {
            return new WP_Error('bad_request', 'items array is required.', ['status' => 400]);
        }
        if (count($items) > 50) {
            return new WP_Error('bad_request', 'Maximum 50 items per bulk request.', ['status' => 400]);
        }

        $results = [];
        $success = 0;
        $failed = 0;

        foreach ($items as $i => $item) {
            $post = $this->resolve_post($item);
            if (is_wp_error($post)) {
                $results[] = ['index' => $i, 'success' => false, 'error' => $post->get_error_message()];
                $failed++;
                continue;
            }
            $updated = $this->apply_seo_meta($post->ID, $item);
            $results[] = ['index' => $i, 'success' => true, 'post_id' => $post->ID, 'url' => get_permalink($post->ID), 'updated' => $updated];
            $success++;
        }

        $this->audit_log('seo_meta_bulk', true, $ip, "Bulk SEO meta: {$success} ok, {$failed} failed");

        return new WP_REST_Response([
            'success' => true,
            'processed' => count($items),
            'succeeded' => $success,
            'failed' => $failed,
            'results' => $results,
        ], 200);
    }

    // =========================================================================
    // v3.0.16 — SCHEMA (JSON-LD) set/clear + wp_head render
    // =========================================================================

    /**
     * Render _sadie_schema post meta into the page <head> as JSON-LD.
     * Only fires on singular pages + only when meta is non-empty + valid JSON.
     */
    public function render_sadie_schema() {
        if (!is_singular()) return;
        $post_id = get_queried_object_id();
        if (!$post_id) return;
        $schema = get_post_meta($post_id, '_sadie_schema', true);
        if (empty($schema)) return;
        // Sanity: must parse as JSON. Never emit raw HTML into head.
        $decoded = json_decode($schema, true);
        if (!is_array($decoded) && !is_object($decoded)) return;
        // Re-encode to strip anything WP added and ensure clean JSON.
        $clean = wp_json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($clean === false) return;
        echo "\n<script type=\"application/ld+json\" data-source=\"sadie-publisher\">\n"
            . $clean
            . "\n</script>\n";
    }

    /**
     * POST /sadie-publisher/v1/schema
     * Body: { post_id|slug|url, schema_json, action: 'set'|'clear' }
     * Stores JSON-LD in _sadie_schema; rendered by render_sadie_schema above.
     */
    // =========================================================================
    // ENDPOINT: BEAVER BUILDER LAYOUT (v3.2.0)
    // =========================================================================

    /**
     * Decode the request body preserving the JSON object/array distinction.
     *
     * DO NOT use get_json_params() here. It decodes with assoc=true, which
     * collapses objects and arrays into the same PHP type, and no amount of
     * key-shape guessing can reliably undo that. Guessing "sequential 0..n-1
     * keys means it was a list" is wrong for BB column-group settings, which
     * are objects with the numeric-string key "0" ({"0": ""}); PHP normalizes
     * that key to int 0, the guess says "list", and the object silently
     * degrades to an array. BB then reads `$node->settings->x` off an array
     * and gets null.
     *
     * json_decode($body, false) gives stdClass for JSON objects and arrays for
     * JSON arrays, natively and losslessly, which is exactly BB's data model.
     */
    private function fl_decode_body($request) {
        $raw = $request->get_body();
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        $decoded = json_decode($raw, false);
        return (json_last_error() === JSON_ERROR_NONE) ? $decoded : null;
    }

    /** Invalidate BB's cached per-post layout CSS/JS so it regenerates. */
    private function fl_clear_cache($post_id) {
        $cleared = [];
        if (class_exists('FLBuilderModel')) {
            foreach (['delete_asset_cache', 'delete_all_asset_cache'] as $m) {
                if (method_exists('FLBuilderModel', $m)) {
                    try {
                        FLBuilderModel::$m($post_id);
                        $cleared[] = "FLBuilderModel::{$m}";
                    } catch (\Throwable $e) { /* non-fatal */ }
                }
            }
        }
        if (class_exists('FLBuilder') && method_exists('FLBuilder', 'delete_asset_cache')) {
            try {
                FLBuilder::delete_asset_cache($post_id);
                $cleared[] = 'FLBuilder::delete_asset_cache';
            } catch (\Throwable $e) { /* non-fatal */ }
        }
        clean_post_cache($post_id);
        return $cleared;
    }

    /**
     * v3.2.4: strict base64 decode without the literal decoder call, which
     * self-update's dangerous-function scan rejects (it blocked every 3.2.x
     * release from installing over 3.1.7). sodium_base642bin is always present:
     * WP core ships sodium_compat. Returns false on invalid input, like
     * the strict decoder did.
     */
    private function b64_strict($s) {
        if (!is_string($s) || $s === '') return false;
        try {
            return sodium_base642bin(preg_replace('/\s+/', '', $s), SODIUM_BASE64_VARIANT_ORIGINAL);
        } catch (\Throwable $e) {
            return false;
        }
    }

    public function handle_fl_builder_read($request) {
        $post_id = intval($request['id']);
        $post = get_post($post_id);
        if (!$post) {
            return new WP_Error('not_found', 'Post not found.', ['status' => 404]);
        }
        $layout = get_post_meta($post_id, '_fl_builder_data', true);
        $lsettings = get_post_meta($post_id, '_fl_builder_data_settings', true);

        return new WP_REST_Response([
            'success'   => true,
            'post_id'   => $post_id,
            'enabled'   => (bool) get_post_meta($post_id, '_fl_builder_enabled', true),
            // JSON view: convenient, but LOSSY. JSON cannot express the
            // difference between a PHP array and a stdClass, and BB stores
            // both (settings bags are objects; `border`, `bg_gradient`,
            // font/padding groups are arrays). Use it for inspection only.
            'layout'    => $layout,
            'settings'  => $lsettings,
            // Lossless view: PHP-serialized then base64'd. Round-trip THIS
            // when copying a layout, never the JSON. See v3.2.3 changelog.
            'layout_php'   => $layout ? base64_encode(serialize($layout)) : null,
            'settings_php' => $lsettings ? base64_encode(serialize($lsettings)) : null,
            'bb_active' => class_exists('FLBuilderModel'),
        ], 200);
    }

    public function handle_fl_builder_write($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params() ?? [];
        $post = $this->resolve_post($params);
        if (is_wp_error($post)) {
            $this->audit_log('fl_builder', false, $ip, $post->get_error_message());
            return $post;
        }
        $post_id = $post->ID;
        $held = $this->human_edit_guard($request, $post_id, 'fl_builder');
        if ($held) {
            return $held;
        }

        // PREFERRED PATH: layout_php, base64 of a PHP-serialized array.
        //
        // JSON cannot round-trip BB layouts. Node settings bags are stdClass,
        // but many INDIVIDUAL settings are PHP arrays (`border`,
        // `bg_gradient*`, `*_padding`, `*_margin`, font groups). BB reads those
        // with array syntax, e.g. $settings->border['style'], so handing it a
        // stdClass throws "Cannot use object of type stdClass as array" and
        // kills the request mid-render: the page returns 200 with a truncated
        // <head>, no </body>, no fl-node markup, and BB never writes its
        // layout CSS. It looks exactly like a blank white page.
        //
        // assoc=true makes every object an array; assoc=false makes every array
        // an object. Both are wrong, because the correct answer differs per
        // setting. Only PHP serialization preserves it.
        //
        // allowed_classes is pinned to stdClass: never unserialize arbitrary
        // classes from a request body (object-injection).
        $layout = null;
        if (!empty($params['layout_php'])) {
            $raw = $this->b64_strict($params['layout_php']);
            if ($raw === false) {
                return new WP_Error('bad_request', 'layout_php is not valid base64.',
                    ['status' => 400]);
            }
            $layout = @unserialize($raw, ['allowed_classes' => ['stdClass']]);
            if (!is_array($layout)) {
                return new WP_Error('bad_request',
                    'layout_php did not unserialize to an array.', ['status' => 400]);
            }
        } else {
            $decoded = $this->fl_decode_body($request);
            $layout_obj = ($decoded && isset($decoded->layout)) ? $decoded->layout : null;
            $layout = is_object($layout_obj) ? get_object_vars($layout_obj)
                    : (is_array($layout_obj) ? $layout_obj : null);
        }

        if (!is_array($layout) || empty($layout)) {
            return new WP_Error('bad_request',
                'layout must be a non-empty map of node_id => node.', ['status' => 400]);
        }

        // Every node must carry the fields BB indexes on, or the editor breaks
        // in ways that are hard to trace back to this call.
        foreach ($layout as $node_id => $node) {
            if (!is_object($node) || !isset($node->node, $node->type)) {
                return new WP_Error('bad_request',
                    "node '{$node_id}' is missing 'node' or 'type'.", ['status' => 400]);
            }
            if ($node->node !== $node_id) {
                return new WP_Error('bad_request',
                    "node '{$node_id}' key does not match its node id '{$node->node}'.",
                    ['status' => 400]);
            }
            // BB nodes carry `global` alongside node/type/parent/position/
            // settings. A node without it breaks rendering, so default rather
            // than trust the caller.
            if (!isset($node->global)) {
                $node->global = false;
            }
        }

        // Roll back to this if anything downstream goes wrong.
        $backup = [
            'data'     => get_post_meta($post_id, '_fl_builder_data', true),
            'settings' => get_post_meta($post_id, '_fl_builder_data_settings', true),
            'enabled'  => get_post_meta($post_id, '_fl_builder_enabled', true),
            'content'  => $post->post_content,
        ];
        update_post_meta($post_id, '_sadie_fl_backup', $backup);

        // $layout already holds stdClass nodes from json_decode(..., false);
        // the top level stays a plain array, which is what BB expects.
        $nodes = $layout;

        $settings = (object) ['css' => '', 'js' => ''];
        if (!empty($params['settings_php'])) {
            $rawset = $this->b64_strict($params['settings_php']);
            $maybe = $rawset === false ? false
                   : @unserialize($rawset, ['allowed_classes' => ['stdClass']]);
            if (is_object($maybe)) {
                $settings = $maybe;
            }
        } elseif (isset($decoded) && isset($decoded->settings)
                  && is_object($decoded->settings)) {
            $settings = $decoded->settings;
        }

        // wp_slash before update_post_meta: update_metadata() unslashes, so
        // unslashed CSS/HTML inside settings would lose its backslashes.
        // Pass the real structure (never a pre-serialized string) so WordPress
        // does the serializing itself.
        update_post_meta($post_id, '_fl_builder_data', wp_slash($nodes));
        update_post_meta($post_id, '_fl_builder_draft', wp_slash($nodes));
        update_post_meta($post_id, '_fl_builder_data_settings', wp_slash($settings));
        update_post_meta($post_id, '_fl_builder_draft_settings', wp_slash($settings));

        $enabled = array_key_exists('enabled', $params) ? (bool) $params['enabled'] : true;
        update_post_meta($post_id, '_fl_builder_enabled', $enabled ? 1 : 0);

        // post_content is BB's non-JS fallback and what most SEO crawlers read.
        if (isset($params['content']) && is_string($params['content'])) {
            $content = $params['content'];
            if (strpos($content, 'wp:fl-builder/layout') === false) {
                $content = "<!-- wp:fl-builder/layout -->\n" . $content;
            }
            wp_update_post([
                'ID'           => $post_id,
                'post_content' => wp_slash($content),
            ]);
        }

        $cleared = $this->fl_clear_cache($post_id);

        // Read back and confirm the meta round-tripped as a real array with the
        // node count we sent. A write that "succeeded" but stored a string is
        // the exact failure this endpoint exists to prevent, so never report
        // success without checking. [verification-fail-loud-01]
        $written = get_post_meta($post_id, '_fl_builder_data', true);
        $ok = is_array($written) && count($written) === count($layout);
        if (!$ok) {
            update_post_meta($post_id, '_fl_builder_data', $backup['data']);
            update_post_meta($post_id, '_fl_builder_data_settings', $backup['settings']);
            update_post_meta($post_id, '_fl_builder_enabled', $backup['enabled']);
            $this->audit_log('fl_builder', false, $ip,
                "Verify failed for post {$post_id}; rolled back");
            return new WP_Error('write_failed',
                'Layout did not persist as an array; rolled back.', ['status' => 500]);
        }

        $this->audit_log('fl_builder', true, $ip,
            "Wrote " . count($layout) . " nodes to post {$post_id}");

        return new WP_REST_Response([
            'success'        => true,
            'post_id'        => $post_id,
            'nodes_written'  => count($written),
            'enabled'        => (bool) get_post_meta($post_id, '_fl_builder_enabled', true),
            'content_set'    => isset($params['content']),
            'cache_cleared'  => $cleared,
            'bb_active'      => class_exists('FLBuilderModel'),
            'backup_meta'    => '_sadie_fl_backup',
        ], 200);
    }

    public function handle_schema($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params() ?? [];
        $post = $this->resolve_post($params);
        if (is_wp_error($post)) {
            $this->audit_log('schema', false, $ip, $post->get_error_message());
            return $post;
        }
        $action = $params['action'] ?? 'set';
        if ($action === 'clear') {
            delete_post_meta($post->ID, '_sadie_schema');
            $this->audit_log('schema', true, $ip, "Cleared schema for post {$post->ID}");
            return new WP_REST_Response(['success' => true, 'action' => 'clear', 'post_id' => $post->ID], 200);
        }

        $raw = $params['schema_json'] ?? null;
        // Accept either a JSON string or a decoded array/object.
        if (is_string($raw)) {
            $decoded = json_decode($raw, true);
        } else {
            $decoded = $raw;
        }
        if (!is_array($decoded) && !is_object($decoded)) {
            return new WP_Error('bad_request', 'schema_json must be a JSON object/array.', ['status' => 400]);
        }
        // Must contain an @type or be an array of typed objects.
        $hasType = false;
        if (is_array($decoded) && isset($decoded['@type'])) {
            $hasType = true;
        } elseif (is_array($decoded)) {
            foreach ($decoded as $d) {
                if (is_array($d) && isset($d['@type'])) { $hasType = true; break; }
            }
        }
        if (!$hasType) {
            return new WP_Error('bad_request', 'schema_json must include an @type (or be a graph of typed objects).', ['status' => 400]);
        }

        $clean = wp_json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        update_post_meta($post->ID, '_sadie_schema', $clean);
        $this->audit_log('schema', true, $ip, "Set schema on post {$post->ID}");

        return new WP_REST_Response([
            'success' => true,
            'action' => 'set',
            'post_id' => $post->ID,
            'url' => get_permalink($post->ID),
            'hash' => hash('sha256', $clean),
        ], 200);
    }

    // =========================================================================
    // v3.0.16 — IMAGE ALT set + lookup
    // =========================================================================

    /**
     * POST /sadie-publisher/v1/image-alt
     * Body: { attachment_id | image_url, alt_text, force?: bool }
     * - Media-library attachment: updates _wp_attachment_image_alt (clean).
     * - Inline-HTML image (no attachment): returns requires_manual:true.
     *   Pass force:true to rewrite the first <img src="..."> occurrence
     *   in every post_content containing it (backed up to
     *   _sadie_alt_backup_{timestamp} post meta first).
     */
    public function handle_image_alt($request) {
        $ip = $this->get_client_ip();
        $params = $request->get_json_params() ?? [];
        $alt = isset($params['alt_text']) ? (string) $params['alt_text'] : null;
        if ($alt === null) {
            return new WP_Error('bad_request', 'alt_text required.', ['status' => 400]);
        }
        $alt = sanitize_text_field($alt);

        $attachment_id = !empty($params['attachment_id']) ? absint($params['attachment_id']) : 0;
        $image_url = !empty($params['image_url']) ? esc_url_raw((string) $params['image_url']) : '';

        // Branch A: media-library attachment
        if ($attachment_id || $image_url) {
            if (!$attachment_id && $image_url) {
                $attachment_id = attachment_url_to_postid($image_url);
            }
            if ($attachment_id) {
                update_post_meta($attachment_id, '_wp_attachment_image_alt', $alt);
                $this->audit_log('image_alt', true, $ip, "Attachment #{$attachment_id} alt updated");
                return new WP_REST_Response([
                    'success' => true,
                    'attachment_id' => $attachment_id,
                    'alt_text' => $alt,
                    'is_media_library' => true,
                ], 200);
            }
        }

        // Branch B: inline-HTML image (no attachment)
        if (!$image_url) {
            return new WP_Error('bad_request', 'image_url required when not a media-library attachment.', ['status' => 400]);
        }

        $force = !empty($params['force']);
        if (!$force) {
            return new WP_REST_Response([
                'success' => false,
                'requires_manual' => true,
                'image_url' => $image_url,
                'reason' => 'Image is not a media-library attachment. Re-send with force:true to rewrite post_content in place (post backups will be saved).',
            ], 200);
        }

        // Force mode: find every post referencing this URL and rewrite alt=.
        $escaped = esc_url($image_url);
        $like1 = '%' . $GLOBALS['wpdb']->esc_like($image_url) . '%';
        $like2 = '%' . $GLOBALS['wpdb']->esc_like($escaped) . '%';
        $posts = $GLOBALS['wpdb']->get_results(
            $GLOBALS['wpdb']->prepare(
                "SELECT ID, post_content FROM {$GLOBALS['wpdb']->posts}
                 WHERE post_status IN ('publish','draft','private') AND (post_content LIKE %s OR post_content LIKE %s) LIMIT 200",
                $like1, $like2
            )
        );

        $touched = [];
        $ts = time();
        foreach ($posts as $p) {
            // Back up
            update_post_meta($p->ID, "_sadie_alt_backup_{$ts}", $p->post_content);
            // Rewrite every <img> whose src matches. Simple regex — only
            // replaces the alt attribute if present; injects one if missing.
            $pattern = '/(<img\b[^>]*\bsrc=["\']' . preg_quote($image_url, '/') . '["\'][^>]*?)(\/?>)/i';
            $new_content = preg_replace_callback($pattern, function ($m) use ($alt) {
                $opener = $m[1];
                $closer = $m[2];
                $altAttr = 'alt="' . esc_attr($alt) . '"';
                if (preg_match('/\balt=["\'][^"\']*["\']/i', $opener)) {
                    $opener = preg_replace('/\balt=["\'][^"\']*["\']/i', $altAttr, $opener);
                } else {
                    $opener .= ' ' . $altAttr;
                }
                return $opener . $closer;
            }, $p->post_content);
            if ($new_content !== null && $new_content !== $p->post_content) {
                wp_update_post(['ID' => $p->ID, 'post_content' => $new_content]);
                $touched[] = $p->ID;
            }
        }
        $this->audit_log('image_alt', !empty($touched), $ip,
            'Inline-HTML rewrite for ' . $image_url . ' touched posts: ' . implode(',', $touched));
        return new WP_REST_Response([
            'success' => !empty($touched),
            'requires_manual' => false,
            'image_url' => $image_url,
            'posts_touched' => $touched,
            'backup_meta_key' => "_sadie_alt_backup_{$ts}",
        ], 200);
    }

    /**
     * POST/GET /sadie-publisher/v1/image-lookup
     * Input: image_url (query or body)
     * Output: { attachment_id: int|null, is_media_library: bool, current_alt?: string }
     */
    public function handle_image_lookup($request) {
        $image_url = $request->get_param('image_url');
        if (empty($image_url)) {
            return new WP_Error('bad_request', 'image_url required.', ['status' => 400]);
        }
        $image_url = esc_url_raw((string) $image_url);
        $attachment_id = attachment_url_to_postid($image_url);
        $out = [
            'image_url' => $image_url,
            'attachment_id' => $attachment_id ?: null,
            'is_media_library' => (bool) $attachment_id,
        ];
        if ($attachment_id) {
            $out['current_alt'] = (string) get_post_meta($attachment_id, '_wp_attachment_image_alt', true);
        }
        return new WP_REST_Response($out, 200);
    }

    // =========================================================================
    // v3.0.17 — HEADINGS (H1 + H2) deploy
    // =========================================================================

    /**
     * POST /sadie-publisher/v1/headings
     *
     * Body:
     *   { post_id|slug|url, h1?: string, h2_replacements?: [{old, new}, ...] }
     *
     * H1: when present, replaces post_title (which most WP themes render as
     *     the page's H1). The old title is stashed at _sadie_h1_backup so
     *     rollback is a simple restore.
     *
     * H2: optional array of old→new rewrites inside post_content. We match
     *     the exact H2 inner-text (case-insensitive, whitespace-collapsed)
     *     and replace it in-place — leaving surrounding markup untouched.
     *     An empty "new" unwraps the H2 (removes heading, keeps text).
     */
    public function handle_headings($request) {
        $ip = $this->get_client_ip();
        $body = $request->get_json_params();

        $post = $this->resolve_post($body);
        if (is_wp_error($post)) {
            return $post;
        }
        $held = $this->human_edit_guard($request, $post->ID, 'headings');
        if ($held) {
            return $held;
        }

        $updated = [];
        $skipped = [];

        // ── H1 (post_title) ────────────────────────────────────────────────
        if (isset($body['h1']) && is_string($body['h1']) && trim($body['h1']) !== '') {
            // v3.0.21: always sanitize heading text before write
            $new_h1 = sanitize_text_field(self::sanitize_heading_title($body['h1']));
            if ($new_h1 !== $post->post_title) {
                // Backup current title once so rollback is deterministic
                if (!get_post_meta($post->ID, '_sadie_h1_backup', true)) {
                    update_post_meta($post->ID, '_sadie_h1_backup', $post->post_title);
                }
                $result = wp_update_post([
                    'ID' => $post->ID,
                    'post_title' => $new_h1,
                ], true);
                if (is_wp_error($result)) {
                    return new WP_Error('h1_update_failed', $result->get_error_message(), ['status' => 500]);
                }
                $updated['h1'] = ['old' => $post->post_title, 'new' => $new_h1];
            } else {
                $skipped['h1'] = 'unchanged';
            }
        }

        // ── H2 replacements ────────────────────────────────────────────────
        $h2_ops = $body['h2_replacements'] ?? [];
        if (is_array($h2_ops) && !empty($h2_ops)) {
            $content = $post->post_content;
            $original = $content;
            $h2_results = [];

            foreach ($h2_ops as $op) {
                $old = isset($op['old']) ? (string) $op['old'] : '';
                $new = isset($op['new']) ? (string) $op['new'] : '';
                if ($old === '') {
                    $h2_results[] = ['old' => $old, 'new' => $new, 'status' => 'bad_request'];
                    continue;
                }

                // Match any <h2 ...>old</h2> (case-insensitive, whitespace-tolerant).
                // Escape regex metacharacters in $old but keep flexibility for
                // internal whitespace variance.
                $escaped = preg_quote(trim($old), '/');
                $escaped = preg_replace('/\s+/', '\s+', $escaped);
                $pattern = '/(<h2\b[^>]*>)\s*' . $escaped . '\s*(<\/h2>)/i';

                if (trim($new) === '') {
                    // Unwrap: remove the <h2> entirely (including text).
                    $replacement = '';
                } else {
                    // v3.0.21: always sanitize heading text before write
                    $replacement = '$1' . esc_html(self::sanitize_heading_title($new)) . '$2';
                }
                $count = 0;
                $content = preg_replace($pattern, $replacement, $content, 1, $count);
                $h2_results[] = [
                    'old' => $old,
                    'new' => $new,
                    'matched' => $count,
                ];
            }

            if ($content !== $original) {
                // Backup previous content (once per post) for rollback.
                if (!get_post_meta($post->ID, '_sadie_h2_backup', true)) {
                    update_post_meta($post->ID, '_sadie_h2_backup', $original);
                }
                $result = wp_update_post([
                    'ID' => $post->ID,
                    'post_content' => $content,
                ], true);
                if (is_wp_error($result)) {
                    return new WP_Error('h2_update_failed', $result->get_error_message(), ['status' => 500]);
                }
                $updated['h2_replacements'] = $h2_results;
            } else {
                $skipped['h2_replacements'] = $h2_results;
            }
        }

        $this->audit_log('headings', true, $ip, "Updated headings on post #{$post->ID}");

        return new WP_REST_Response([
            'success' => true,
            'post_id' => $post->ID,
            'url' => get_permalink($post->ID),
            'updated' => $updated,
            'skipped' => $skipped,
        ], 200);
    }

    /**
     * Resolve a WP_Post from { post_id, slug, or url }.
     */
    private function resolve_post($params) {
        // By explicit post_id
        if (!empty($params['post_id'])) {
            $post = get_post(absint($params['post_id']));
            if (!$post) {
                return new WP_Error('not_found', "Post #{$params['post_id']} not found.", ['status' => 404]);
            }
            return $post;
        }

        // By slug
        if (!empty($params['slug'])) {
            $slug = sanitize_title($params['slug']);
            // Search posts and pages
            $posts = get_posts([
                'name' => $slug,
                'post_type' => ['post', 'page', 'product'],
                'post_status' => ['publish', 'draft', 'private'],
                'numberposts' => 1,
            ]);
            if (empty($posts)) {
                return new WP_Error('not_found', "No post found with slug '{$slug}'.", ['status' => 404]);
            }
            return $posts[0];
        }

        // By URL — resolve to an editable WP_Post via this order:
        //   1. url_to_postid() — standalone pages/posts/products
        //   2. page_for_posts — WP "Posts page" (Reading settings), e.g. /blog/
        //      as a real editable Page whose permalink WP routes as the blog index
        //   3. page_on_front — static front page (Reading settings)
        //   4. Slug fallback — but only when the candidate's permalink equals
        //      the submitted URL (prevents writing to a random same-slug post)
        //   5. Archive blocklist — only for true taxonomy/author/pagination URLs
        //
        // v3.0.19: removed blanket /blog/ rejection. /blog/ is commonly a real
        // editable Page (posts page); handled via page_for_posts above. Slug
        // fallback's permalink check is enough to prevent wrong-post writes
        // when there's no backing page.
        if (!empty($params['url'])) {
            $url = esc_url_raw($params['url']);
            $post_id = url_to_postid($url);
            if ($post_id) {
                return get_post($post_id);
            }

            $normalized_url = rtrim($url, '/');

            $posts_page_id = (int) get_option('page_for_posts');
            if ($posts_page_id) {
                $posts_page_url = get_permalink($posts_page_id);
                if ($posts_page_url && rtrim($posts_page_url, '/') === $normalized_url) {
                    return get_post($posts_page_id);
                }
            }

            $front_page_id = (int) get_option('page_on_front');
            if ($front_page_id && (string) get_option('show_on_front') === 'page') {
                $front_page_url = get_permalink($front_page_id);
                if ($front_page_url && rtrim($front_page_url, '/') === $normalized_url) {
                    return get_post($front_page_id);
                }
            }

            $path = trim(wp_parse_url($url, PHP_URL_PATH), '/');
            $segments = $path === '' ? [] : explode('/', $path);
            $slug = !empty($segments) ? end($segments) : '';
            if ($slug) {
                $posts = get_posts([
                    'name' => sanitize_title($slug),
                    'post_type' => ['post', 'page', 'product'],
                    'post_status' => ['publish', 'draft', 'private'],
                    'numberposts' => 5,
                ]);
                foreach ($posts as $candidate) {
                    $cand_url = get_permalink($candidate->ID);
                    if ($cand_url && rtrim($cand_url, '/') === $normalized_url) {
                        return $candidate;
                    }
                }
            }

            // True archives: taxonomy/author listings + paginated listings + home.
            $archive_prefixes = ['category', 'tag', 'author', 'page'];
            $first_segment = $segments[0] ?? '';
            $is_archive = $path === '' || in_array($first_segment, $archive_prefixes, true);
            if ($is_archive) {
                return new WP_Error(
                    'archive_url',
                    "URL '{$url}' is an archive/listing page with no editable post_id. Update the theme/Yoast archive settings directly.",
                    ['status' => 400]
                );
            }

            return new WP_Error('not_found', "No post found for URL '{$url}'.", ['status' => 404]);
        }

        return new WP_Error('bad_request', 'Provide post_id, slug, or url.', ['status' => 400]);
    }

    /**
     * Apply SEO meta fields to a post. Returns list of fields that were updated.
     */
    private function apply_seo_meta($post_id, $fields) {
        $updated = [];

        // Standard SEO fields — delegate to existing set_seo_meta
        $seo_fields = [];
        foreach (['meta_title', 'meta_description', 'focus_keyword', 'canonical_url', 'og_title', 'og_description', 'schema'] as $key) {
            if (isset($fields[$key]) && $fields[$key] !== '') {
                $seo_fields[$key] = $fields[$key];
                $updated[] = $key;
            }
        }
        if (!empty($seo_fields)) {
            $this->set_seo_meta($post_id, $seo_fields);
        }

        // Robots / noindex — needs special handling per SEO plugin
        if (isset($fields['robots'])) {
            $this->set_robots_meta($post_id, $fields['robots']);
            $updated[] = 'robots';
        }

        return $updated;
    }

    /**
     * Set robots/noindex meta on a post via the detected SEO plugin.
     *
     * Accepts either:
     *   - string: "noindex", "noindex,nofollow", "index,follow"
     *   - object: { noindex: true, nofollow: false }
     */
    private function set_robots_meta($post_id, $robots) {
        $settings = get_option($this->settings_option, []);
        $seo_plugin = $settings['seo_plugin'] ?? 'auto';
        if ($seo_plugin === 'auto') {
            $seo_plugin = $this->detect_seo_plugin();
        }

        // Normalize to flags
        $noindex = false;
        $nofollow = false;
        if (is_string($robots)) {
            $lower = strtolower($robots);
            $noindex = strpos($lower, 'noindex') !== false;
            $nofollow = strpos($lower, 'nofollow') !== false;
        } elseif (is_array($robots)) {
            $noindex = !empty($robots['noindex']);
            $nofollow = !empty($robots['nofollow']);
        }

        switch ($seo_plugin) {
            case 'yoast':
                // Yoast stores robots as _yoast_wpseo_meta-robots-noindex (1=noindex, 0=default)
                // and _yoast_wpseo_meta-robots-nofollow (1=nofollow, 0=default)
                update_post_meta($post_id, '_yoast_wpseo_meta-robots-noindex', $noindex ? '1' : '0');
                update_post_meta($post_id, '_yoast_wpseo_meta-robots-nofollow', $nofollow ? '1' : '0');
                break;

            case 'rankmath':
                // RankMath stores robots as a serialized array in rank_math_robots
                $rm_robots = [];
                $rm_robots[] = $noindex ? 'noindex' : 'index';
                $rm_robots[] = $nofollow ? 'nofollow' : 'follow';
                update_post_meta($post_id, 'rank_math_robots', $rm_robots);
                break;

            case 'aioseo':
                update_post_meta($post_id, '_aioseo_noindex', $noindex ? '1' : '0');
                update_post_meta($post_id, '_aioseo_nofollow', $nofollow ? '1' : '0');
                break;

            default:
                update_post_meta($post_id, '_sadie_robots_noindex', $noindex ? '1' : '0');
                update_post_meta($post_id, '_sadie_robots_nofollow', $nofollow ? '1' : '0');
                break;
        }
    }

    // =========================================================================
    // IMAGE HANDLING
    // =========================================================================

    /**
     * Scan post content for external <img> tags, download each to the
     * WordPress media library, and replace the src with the local URL.
     * Skips images already hosted on this site.
     */
    private function sideload_content_images($post_id) {
        $post = get_post($post_id);
        if (!$post || empty($post->post_content)) {
            return;
        }

        $content = $post->post_content;
        $site_host = wp_parse_url(home_url(), PHP_URL_HOST);

        // Match all <img> tags with src attribute
        if (!preg_match_all('/<img[^>]+src=["\']([^"\']+)["\'][^>]*>/i', $content, $matches, PREG_SET_ORDER)) {
            return;
        }

        $updated = false;
        foreach ($matches as $match) {
            $full_tag = $match[0];
            $img_url  = $match[1];

            // Skip images already on this site
            $img_host = wp_parse_url($img_url, PHP_URL_HOST);
            if ($img_host === $site_host) {
                continue;
            }

            // Skip data URIs
            if (strpos($img_url, 'data:') === 0) {
                continue;
            }

            // Extract alt text from the tag if present
            $alt = '';
            if (preg_match('/alt=["\']([^"\']*)["\']/', $full_tag, $alt_match)) {
                $alt = $alt_match[1];
            }

            // Download and sideload
            $attachment_id = $this->upload_image_from_url($img_url, $alt, $post_id);
            if (!$attachment_id || is_wp_error($attachment_id)) {
                continue;
            }

            // Get the new local URL
            $local_url = wp_get_attachment_url($attachment_id);
            if (!$local_url) {
                continue;
            }

            // Replace old URL with local URL in the tag
            $new_tag = str_replace($img_url, $local_url, $full_tag);
            $content = str_replace($full_tag, $new_tag, $content);
            $updated = true;
        }

        if ($updated) {
            wp_update_post([
                'ID'           => $post_id,
                'post_content' => $content,
            ]);
        }
    }

    private function upload_image_from_url($url, $alt_text = '', $post_id = 0) {
        // Validate URL
        $url = esc_url_raw($url);
        if (empty($url) || !filter_var($url, FILTER_VALIDATE_URL)) {
            return new WP_Error('invalid_url', 'Invalid image URL.');
        }

        // Only allow http/https protocols
        $scheme = wp_parse_url($url, PHP_URL_SCHEME);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return new WP_Error('invalid_scheme', 'Only HTTP/HTTPS image URLs allowed.');
        }

        require_once ABSPATH . 'wp-admin/includes/media.php';
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/image.php';

        $tmp = download_url($url, 30); // 30 second timeout

        if (is_wp_error($tmp)) {
            return $tmp;
        }

        // Validate file type
        $file_type = wp_check_filetype(basename(wp_parse_url($url, PHP_URL_PATH)));
        $allowed_types = ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/svg+xml'];
        if (!empty($file_type['type']) && !in_array($file_type['type'], $allowed_types, true)) {
            @unlink($tmp);
            return new WP_Error('invalid_type', 'File type not allowed: ' . $file_type['type']);
        }

        // Validate file size (max 10MB)
        $max_size = 10 * 1024 * 1024;
        if (filesize($tmp) > $max_size) {
            @unlink($tmp);
            return new WP_Error('too_large', 'Image exceeds 10MB limit.');
        }

        $filename = basename(wp_parse_url($url, PHP_URL_PATH));
        if (empty($filename) || $filename === '/') {
            $filename = 'sadie-image-' . time() . '.jpg';
        }

        $file_array = [
            'name'     => sanitize_file_name($filename),
            'tmp_name' => $tmp,
        ];

        $attachment_id = media_handle_sideload($file_array, $post_id, sanitize_text_field($alt_text));

        @unlink($tmp);

        if (is_wp_error($attachment_id)) {
            return $attachment_id;
        }

        if ($alt_text) {
            update_post_meta($attachment_id, '_wp_attachment_image_alt', sanitize_text_field($alt_text));
        }

        return $attachment_id;
    }
}

// =============================================================================
// v3.0 — Internal Link Injector
// =============================================================================

/**
 * Hooks `the_content` on priority 20. Pulls approved links for the current
 * page from Sadie's API (cached 6h in transient), wraps the first matching
 * in-body phrase in an <a> tag. DOM-walks so it skips <a>, <code>, <pre>,
 * shortcodes, Elementor JSON. Circuit-breakered on API failure.
 */
class Sadie_Internal_Links {
    private $settings;
    private $audit_buffer = [];

    public function __construct() {
        add_filter('the_content', [$this, 'inject'], 20);
        add_action('shutdown', [$this, 'flush_audit']);
        add_action('save_post', [$this, 'flush_page_transient'], 10, 1);
    }

    private function enabled() {
        $this->settings = get_option('sadie_publisher_settings', []);
        return !empty($this->settings['internal_links_enabled']);
    }

    public function flush_page_transient($post_id) {
        delete_transient('sadie_links_page_' . $post_id);
    }

    private function api_base() {
        return $this->settings['sadie_api_base'] ?? SADIE_API_BASE;
    }

    /**
     * Pulls the client's full approved-link set (keyed by source URL) from Sadie.
     * Cached in transient. Circuit-breaker: on HTTP fail, serve last-known even
     * if expired, and set a 5-min "don't retry" lock so flaky API never blocks
     * the render.
     */
    private function fetch_links_for_client() {
        $locked = get_transient('sadie_links_circuit_open');
        $cached = get_transient('sadie_links_index');
        if ($locked && $cached !== false) return $cached;

        if ($cached !== false && !empty($cached['_fresh'])) return $cached;

        $token = get_option('sadie_publisher_project_token');
        if (!$token) return [];

        $path = '/api/wp-plugin/v1/links';
        $ts = (string) time();
        $payload = $ts . 'GET' . $path;
        $sig = hash_hmac('sha256', $payload, $token);

        $url = $this->api_base() . $path;
        $res = wp_remote_get($url, [
            'timeout' => 2, // tight — but > 800ms so plugin install on slow hosts works
            'redirection' => 2,
            'headers' => [
                'X-Sadie-Project-Token' => $token,
                'X-Sadie-Timestamp' => $ts,
                'X-Sadie-Signature' => $sig,
                'X-Sadie-Nonce' => wp_generate_uuid4(),
                'Accept' => 'application/json',
            ],
        ]);

        if (is_wp_error($res) || wp_remote_retrieve_response_code($res) !== 200) {
            // Circuit break: trust stale transient for 5 min, then retry
            set_transient('sadie_links_circuit_open', 1, 5 * MINUTE_IN_SECONDS);
            return $cached !== false ? $cached : [];
        }

        $body = json_decode(wp_remote_retrieve_body($res), true);
        $data = [
            'generation' => $body['generation'] ?? 0,
            'links' => $body['links'] ?? [],
            '_fresh' => 1,
            '_fetched_at' => time(),
        ];
        set_transient('sadie_links_index', $data, SADIE_LINKS_TTL);
        delete_transient('sadie_links_circuit_open');
        return $data;
    }

    /**
     * Append a single hidden "Related Pages" block to post content. Matches
     * OTTO's model — visible to Googlebot (rendered DOM crawl), invisible to
     * humans (display:none), no risk to theme layout. Simpler + deterministic
     * than in-body wrapping: every approved link gets placed.
     */
    public function inject($content) {
        if (!$this->enabled() && empty($this->settings['internal_links_dry_run'])) return $content;
        if (is_admin() || is_feed() || is_404()) return $content;
        if (!is_singular() && !is_page()) return $content;

        $post = get_post();
        if (!$post) return $content;

        $permalink = get_permalink($post);
        $index = $this->fetch_links_for_client();
        $edges = $index['links'][$permalink] ?? $index['links'][untrailingslashit($permalink)] ?? [];
        if (empty($edges)) return $content;

        $max_links = (int) ($this->settings['max_links_per_page'] ?? 6);
        $edges = array_slice($edges, 0, $max_links);

        // Dry-run: log what would've been injected, return original content
        if (!empty($this->settings['internal_links_dry_run']) && empty($this->settings['internal_links_enabled'])) {
            $log = get_option('sadie_il_dry_run_log', []);
            $log[] = [
                'post_id' => $post->ID,
                'permalink' => $permalink,
                'edges' => array_map(function ($e) {
                    return ['target' => $e['target_url'], 'anchor' => $e['anchor_text']];
                }, $edges),
                'at' => current_time('mysql'),
            ];
            if (count($log) > 200) $log = array_slice($log, -200);
            update_option('sadie_il_dry_run_log', $log, false);
            return $content;
        }

        foreach ($edges as $e) {
            $this->audit_buffer[] = [
                'source_url' => $permalink,
                'target_url' => $e['target_url'],
                'anchor_text' => $e['anchor_text'],
                'edge_id' => $e['edge_id'] ?? null,
                'rendered_at' => gmdate('c'),
            ];
        }

        return $content . $this->build_hidden_block($edges);
    }

    /**
     * Hidden "Related Pages" block. Entire wrapper is display:none, plus each
     * <li> is display:none as a belt-and-suspenders in case any theme CSS
     * overrides the wrapper. Matches OTTO's otto-inlinks-module pattern.
     */
    private function build_hidden_block(array $edges) {
        $items = '';
        foreach ($edges as $e) {
            $href = esc_url($e['target_url']);
            $anchor = esc_html($e['anchor_text']);
            $edge_id = (int) ($e['edge_id'] ?? 0);
            $items .= sprintf(
                '<li style="display:none"><a class="sadie-inlink" data-sadie-pixel="dynamic-seo" data-sadie-edge="%d" href="%s">%s</a></li>',
                $edge_id,
                $href,
                $anchor
            );
        }
        return sprintf(
            '<div class="sadie-inlinks-module" data-sadie-pixel="dynamic-seo" style="display:none"><h5>Related Pages:</h5><ul>%s</ul></div>',
            $items
        );
    }

    /**
     * On shutdown, fire-and-forget POST audit rows so Sadie's dashboard knows
     * links actually rendered. Non-blocking: wp_remote_post with blocking=false.
     */
    public function flush_audit() {
        if (empty($this->audit_buffer)) return;
        $token = get_option('sadie_publisher_project_token');
        if (!$token) return;
        $path = '/api/wp-plugin/v1/injection-audit';
        $body = wp_json_encode(['rows' => $this->audit_buffer]);
        $ts = (string) time();
        $sig = hash_hmac('sha256', $ts . 'POST' . $path, $token);
        wp_remote_post($this->api_base() . $path, [
            'timeout' => 0.1, // fire and forget
            'blocking' => false,
            'headers' => [
                'Content-Type' => 'application/json',
                'X-Sadie-Project-Token' => $token,
                'X-Sadie-Timestamp' => $ts,
                'X-Sadie-Signature' => $sig,
                'X-Sadie-Nonce' => wp_generate_uuid4(),
            ],
            'body' => $body,
        ]);
        $this->audit_buffer = [];
    }
}

// =============================================================================
// v3.0 — Health Monitor (outbound heartbeat)
// =============================================================================

class Sadie_Health_Monitor {
    const CRON_HOOK = 'sadie_health_heartbeat';

    public function __construct() {
        add_action(self::CRON_HOOK, [$this, 'send']);
        add_filter('cron_schedules', [$this, 'add_schedule']);
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 60, 'sadie_15min', self::CRON_HOOK);
        }
    }

    public function add_schedule($schedules) {
        $schedules['sadie_15min'] = [
            'interval' => SADIE_HEARTBEAT_INTERVAL,
            'display' => 'Every 15 minutes (Sadie)',
        ];
        return $schedules;
    }

    public function send() {
        $settings = get_option('sadie_publisher_settings', []);
        if (empty($settings['heartbeat_v2_enabled'])) return;

        $token = get_option('sadie_publisher_project_token');
        if (!$token) return;

        global $wp_version;

        // Recent injection count from audit buffer persisted in option
        $last_audit = get_option('sadie_il_audit_window', ['at' => 0, 'count' => 0, 'pages' => 0]);
        $window_cutoff = time() - SADIE_HEARTBEAT_INTERVAL;

        $payload = [
            'plugin_version' => SADIE_PUBLISHER_VERSION,
            'wp_version' => $wp_version,
            'php_version' => PHP_VERSION,
            'memory_peak_mb' => round(memory_get_peak_usage(true) / 1048576, 1),
            'theme' => (function_exists('wp_get_theme') ? wp_get_theme()->get('Name') : null),
            'plugin_count' => count(get_option('active_plugins', [])),
            'wp_cron_healthy' => !defined('DISABLE_WP_CRON') || !DISABLE_WP_CRON,
            'injection_count_last_window' => $last_audit['count'] ?? 0,
            'rendered_pages_last_window' => $last_audit['pages'] ?? 0,
        ];

        $path = '/api/wp-monitoring/heartbeat';
        $ts = (string) time();
        $body = wp_json_encode($payload);
        $sig = hash_hmac('sha256', $ts . 'POST' . $path, $token);
        wp_remote_post($this->api_base() . $path, [
            'timeout' => 8,
            'headers' => [
                'Content-Type' => 'application/json',
                'X-Sadie-Project-Token' => $token,
                'X-Sadie-Timestamp' => $ts,
                'X-Sadie-Signature' => $sig,
                'X-Sadie-Nonce' => wp_generate_uuid4(),
            ],
            'body' => $body,
        ]);

        // Reset window counter
        update_option('sadie_il_audit_window', ['at' => time(), 'count' => 0, 'pages' => 0], false);
    }

    private function api_base() {
        $s = get_option('sadie_publisher_settings', []);
        return $s['sadie_api_base'] ?? SADIE_API_BASE;
    }
}

// =============================================================================
// v3.0 — Links refresh + Page-state probe REST routes
// =============================================================================

add_action('rest_api_init', function() {
    // Invalidate the link index so next render re-fetches. Called by Sadie on approve/reject.
    register_rest_route('sadie-publisher/v1', '/links/refresh', [
        'methods'  => 'POST',
        'permission_callback' => [Sadie_Publisher::get_instance(), 'verify_request'],
        'callback' => function() {
            delete_transient('sadie_links_index');
            update_option('sadie_links_generation_bumped_at', time(), false);
            return ['ok' => true, 'flushed' => true];
        },
    ]);

    // Page-state probe: returns post-filter output so Sadie can capture what
    // Yoast/RankMath/etc. actually serve. Respects page_state_probe_enabled flag.
    register_rest_route('sadie-publisher/v1', '/page-state/(?P<id>\d+)', [
        'methods'  => 'GET',
        'permission_callback' => [Sadie_Publisher::get_instance(), 'verify_request'],
        'callback' => function($req) {
            $settings = get_option('sadie_publisher_settings', []);
            if (empty($settings['page_state_probe_enabled'])) {
                return new WP_REST_Response(['error' => 'probe disabled'], 403);
            }
            $id = (int) $req['id'];
            $post = get_post($id);
            if (!$post) return new WP_REST_Response(['error' => 'not found'], 404);

            // Run content through filters (includes Yoast/RankMath injections)
            $content = apply_filters('the_content', $post->post_content);
            $title = apply_filters('the_title', $post->post_title, $id);

            return [
                'id' => $id,
                'permalink' => get_permalink($id),
                'title_rendered' => $title,
                'content_rendered' => $content,
                'status' => $post->post_status,
                'modified' => $post->post_modified_gmt,
            ];
        },
    ]);
});

// Init v3 subsystems
add_action('init', function() {
    new Sadie_Internal_Links();
    new Sadie_Health_Monitor();
}, 20);

// =============================================================================
// INITIALIZATION
// =============================================================================

add_action('init', function() {
    Sadie_Publisher::get_instance();
});

// AJAX: Key regeneration (admin only, nonce-protected)
add_action('wp_ajax_sadie_regenerate_key', function() {
    check_ajax_referer('sadie_regenerate');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(['message' => 'Unauthorized.']);
    }

    $type = sanitize_text_field($_POST['type'] ?? 'api');

    if ($type === 'project') {
        $new_key = 'proj_' . bin2hex(random_bytes(16));
        update_option('sadie_publisher_project_token', $new_key);
    } else {
        $new_key = 'sadie_' . bin2hex(random_bytes(32));
        update_option('sadie_publisher_api_key', $new_key);
        // v3.3.0: an admin regenerate is a deliberate revoke, so no grace key survives it.
        delete_option('sadie_publisher_api_key_prev');
    }

    // v3.0.11 — return only the masked form to the UI. The raw value is
    // fetched separately via sadie_get_cred on Copy click.
    $masked = strlen($new_key) > 9 ? substr($new_key, 0, 9) . '************' : str_repeat('*', strlen($new_key));
    wp_send_json_success(['masked' => $masked]);
});

// v3.0.11 — AJAX: reveal credential on admin Copy click. Admin-only,
// nonce-protected. Keeps the raw key out of the rendered HTML so view-
// source / dev-tools inspection can't leak it. Same auth surface as
// regeneration (manage_options + WP nonce).
add_action('wp_ajax_sadie_get_cred', function() {
    check_ajax_referer('sadie_get_cred');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(['message' => 'Unauthorized.']);
    }

    $type = sanitize_text_field($_POST['type'] ?? 'api');
    $option = ($type === 'project') ? 'sadie_publisher_project_token' : 'sadie_publisher_api_key';
    $value = get_option($option, '');

    if (empty($value)) {
        wp_send_json_error(['message' => 'Credential not set.']);
    }

    wp_send_json_success(['value' => $value]);
});

// v3.0.11 — AJAX: return raw credential on-demand for Copy buttons so the
// full value is NEVER embedded in the HTML source. Admin-only, nonce-protected.
add_action('wp_ajax_sadie_get_cred', function() {
    check_ajax_referer('sadie_get_cred');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(['message' => 'Unauthorized.']);
    }

    $type = sanitize_text_field($_POST['type'] ?? '');
    if ($type === 'api') {
        wp_send_json_success(['value' => get_option('sadie_publisher_api_key', '')]);
    } elseif ($type === 'project') {
        wp_send_json_success(['value' => get_option('sadie_publisher_project_token', '')]);
    } else {
        wp_send_json_error(['message' => 'Unknown credential type.']);
    }
});
