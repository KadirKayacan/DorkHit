"""Ready-made dork recipes ("presets") for one-command, plain-language scanning.

Anyone can run e.g. `dorkhit find webcams` or `dorkhit find leaked-documents --site example.com`
without knowing Google dork syntax. Recipes are plain query templates with a scope mode:

  auto    - scope with site:<target> when a target is given, otherwise run globally
  global  - only run when no target is given (global browsing recipes, e.g. public webcams)
  target  - only run when a target is given (templates that reference {domain}/{name})
"""

from __future__ import annotations

from .models import QueryItem
from .query import apply_scope, normalize_query_text, template_substitute, validate_query

# (title, query, mode, severity)
RecipeItem = tuple[str, str, str, str]


def _q(title: str, query: str, mode: str = "auto", severity: str = "medium") -> RecipeItem:
    return (title, query, mode, severity)


RECIPES: dict[str, dict] = {
    "webcams": {
        "title": "Public webcams / IP cameras",
        "description": "Finds internet-facing camera interfaces and streams (Axis, Hikvision, Dahua, DVR/NVR, generic webcams).",
        "tags": ["webcam", "camera", "iot", "osint"],
        "items": [
            _q("Axis live view", 'intitle:"Live View / - AXIS" | intitle:"Live View" inurl:view.shtml'),
            _q("Network / IP camera titles", 'intitle:"Network Camera" | intitle:"IP Camera" | intitle:"Web Camera" | intitle:"NetCam"'),
            _q("Axis CGI streams", "inurl:/axis-cgi/mjpg/video.cgi | inurl:axis-cgi/mjpg | inurl:/axis-cgi/jpg"),
            _q("Generic MJPEG streams", "inurl:mjpg | inurl:mpeg4 | inurl:videostream.cgi | inurl:video.cgi | inurl:/cgi-bin/mjpg/video.cgi"),
            _q("Hikvision / Dahua interfaces", 'intitle:"Hikvision" | intitle:"Dahua" | inurl:/doc/page/login.asp | inurl:/RPC2_Login'),
            _q("DVR / NVR web viewers", 'intitle:"DVR" inurl:login | intitle:"NVR" inurl:login | intitle:"Web Viewer"'),
            _q("Webcam server software", 'intitle:"WebcamXP" | intitle:"Yawcam" | intitle:"Blue Iris" | intitle:"Webcam 7"'),
            _q("Viewer pages", "inurl:view/view.shtml | inurl:view/index.shtml | inurl:/cgi-bin/image.cgi | inurl:/cgi-bin/jpg/image.cgi"),
            _q("Snapshot endpoints", 'inurl:snapshot.jpg | inurl:current.jpg inurl:cam | inurl:image.jpg inurl:camera'),
            _q("Generic camera pages", 'intitle:"Live Camera" | intitle:"Live Webcam" | intitle:"IPCam" | inurl:webcam'),
            _q("Camera brands", 'intitle:"Panasonic" inurl:viewer | intitle:"Sony" inurl:camera | intitle:"Canon" inurl:webview | intitle:"Mobotix"'),
            _q("Video streams", 'inurl:"/video.mjpg" | inurl:"/live.mjpg" | inurl:"/stream.mjpg" | inurl:"/mjpg/video"'),
        ],
    },
    "city-cameras": {
        "title": "City, traffic and weather cameras",
        "description": "Finds public traffic cameras, city cams, weather cams and live street views indexed by search engines.",
        "tags": ["city-camera", "traffic", "camera", "osint"],
        "items": [
            _q("Traffic camera titles", 'intitle:"Traffic Camera" | intitle:"Traffic Cam" | intitle:"Live Traffic"'),
            _q("Traffic cam URLs", "inurl:trafficcam | inurl:traffic-cam | inurl:traffic_camera | inurl:trafficcams"),
            _q("City camera titles and URLs", 'intitle:"City Camera" | intitle:"City Cam" | inurl:citycam | inurl:city-camera'),
            _q("Weather cameras", 'intitle:"Weather Camera" | intitle:"Weather Cam" | inurl:weathercam | inurl:weather-cam'),
            _q("Live street / webcam pages", 'inurl:webcam inurl:traffic | inurl:livecam | inurl:webcam inurl:city | "live camera" "city"'),
            _q("Government traffic cams", 'site:*.gov "traffic camera" | site:*.gov "live traffic" | site:*.gov inurl:camera', "global"),
            _q("University cameras", 'site:*.edu inurl:webcam | site:*.edu "live camera" | site:*.edu inurl:camera', "global"),
            _q("EarthCam and Windy", 'site:earthcam.com | site:windy.com webcam | inurl:earthcam', "global"),
            _q("World / city cam directories", "inurl:worldcam | inurl:mycams | inurl:citycams | inurl:cameras inurl:live"),
            _q("JPEG traffic snapshots", 'inurl:traffic.jpg | inurl:traffic.jpeg | inurl:cam.jpg | inurl:roadcam | inurl:road-cam'),
            _q("Turkish city cameras", '"canli kamera" | "trafik kamera" | "sehir kamerasi" | "mobese" inurl:kamera'),
            _q("Stream pages", 'inurl:/view/view.shtml traffic | inurl:mjpg inurl:traffic | "traffic" "live view" inurl:cam'),
        ],
    },
    "exposed-secrets": {
        "title": "Exposed secrets and credentials",
        "description": "Environment files, API keys, private keys, tokens and configuration secrets.",
        "tags": ["secrets", "credentials", "exposed"],
        "items": [
            _q("Environment files", "ext:env | ext:env.local | inurl:.env | inurl:.env.production | inurl:.env.backup", severity="critical"),
            _q("Config files", "ext:ini | ext:conf | ext:cfg | ext:yml | ext:yaml intext:password | intext:secret | intext:token", severity="high"),
            _q("Private keys", "ext:pem | ext:key | inurl:id_rsa | inurl:id_ed25519 | intext:PRIVATE KEY", severity="critical"),
            _q("Cloud credentials", 'intext:"AWS_ACCESS_KEY_ID" | intext:"aws_secret_access_key" | intext:"service_account" intext:"private_key"', severity="critical"),
            _q("Tokens in JavaScript", 'intext:"apiKey" | intext:"api_key" | intext:"clientSecret" ext:js', severity="high"),
            _q("Backup config files", "inurl:wp-config.bak | inurl:config.bak | inurl:.env.bak | inurl:settings.py.bak", severity="high"),
            _q("Password files", 'intext:"password" (ext:txt | ext:log | ext:csv | ext:xls | ext:xlsx)', severity="high"),
            _q("Git exposure", 'inurl:"/.git/config" | inurl:"/.git/HEAD" | inurl:".git/index"', severity="critical"),
            _q("CI/CD secrets", "inurl:.gitlab-ci.yml intext:token | inurl:Jenkinsfile intext:credentials | inurl:.npmrc intext:_authToken", severity="high"),
            _q("Database connection strings", 'intext:"mysql://" | intext:"postgres://" | intext:"mongodb://" | intext:"redis://"', severity="high"),
        ],
    },
    "leaked-documents": {
        "title": "Leaked / confidential documents",
        "description": "Confidential, internal, HR and financial documents exposed as PDF, Office or spreadsheet files.",
        "tags": ["documents", "leaks", "osint"],
        "items": [
            _q("Confidential docs", '"confidential" | "internal use only" | "not for distribution" | "employee only" | "do not distribute" (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', severity="high"),
            _q("Office and PDF files", "ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:ppt | ext:pptx | ext:csv"),
            _q("HR and employee lists", '("employee list" | "staff list" | "personnel" | "salary" | "payroll") (ext:xls | ext:xlsx | ext:csv | ext:pdf)'),
            _q("Invoices and contracts", '("invoice" | "contract" | "agreement" | "proposal" | "quotation") (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)'),
            _q("Credentials in documents", '("password" | "username" | "login") (ext:xls | ext:xlsx | ext:csv | ext:pdf | ext:docx)', severity="high"),
            _q("Customer data exports", '("customer list" | "client list" | "user data" | "email list") (ext:csv | ext:xls | ext:xlsx)'),
            _q("Internal reports", '("internal report" | "draft" | "restricted" | "private") (filetype:pdf | filetype:docx)'),
            _q("Technical diagrams", "ext:dwg | ext:dxf | ext:step | ext:stp | ext:igs"),
        ],
    },
    "backup-files": {
        "title": "Backup and old files",
        "description": "Backup archives, SQL dumps, old copies and editor leftovers.",
        "tags": ["backup", "exposed"],
        "items": [
            _q("Backup extensions", "ext:bak | ext:old | ext:orig | ext:backup | ext:bkp | ext:bkf"),
            _q("SQL backups", "ext:sql | ext:sql.gz | ext:sql.zip | ext:dmp | ext:dump", severity="high"),
            _q("Archives", "ext:zip | ext:rar | ext:7z | ext:tar | ext:tar.gz | ext:tgz"),
            _q("Backup paths", "inurl:backup | inurl:backups | inurl:bak | inurl:old | inurl:dump | inurl:copy"),
            _q("Database files", "ext:db | ext:sqlite | ext:sqlite3 | ext:mdb | ext:dbf"),
            _q("WordPress backups", "inurl:wp-config.bak | inurl:wp-content/backup | ext:sql inurl:wp-"),
            _q("Temp and swap files", "ext:swp | ext:swo | ext:tmp | ext:save"),
            _q("Backup archives with names", 'inurl:backup.zip | inurl:backup.tar.gz | inurl:backup.sql | inurl:site_backup | inurl:db_backup'),
        ],
    },
    "admin-logins": {
        "title": "Admin and login panels",
        "description": "Administrative dashboards, login portals and management interfaces.",
        "tags": ["admin", "login"],
        "items": [
            _q("Admin panels", 'intitle:admin | intitle:"Admin Panel" | intitle:"Control Panel" | intitle:"Dashboard" inurl:admin', severity="high"),
            _q("Login pages", 'inurl:login | inurl:signin | intitle:Login | intitle:"Sign in"'),
            _q("Admin URLs", "inurl:admin | inurl:administrator | inurl:adminlogin | inurl:admin.php"),
            _q("WordPress login", "inurl:wp-admin | inurl:wp-login.php"),
            _q("Database panels", "intitle:phpMyAdmin | inurl:phpmyadmin | intitle:Adminer | inurl:adminer.php | intitle:pgAdmin"),
            _q("DevOps dashboards", 'intitle:"Dashboard [Jenkins]" | intitle:"Grafana" | intitle:"Kibana" | intitle:Portainer'),
            _q("Portals and webmail", "inurl:portal | inurl:webmail | inurl:roundcube | inurl:cpanel | inurl:webmin"),
            _q("VPN and remote access", 'intitle:"GlobalProtect" | intitle:"SSL VPN" | inurl:/remote/login | intitle:"Citrix"'),
        ],
    },
    "directory-listings": {
        "title": "Open directory listings",
        "description": "Servers exposing directory indexes with sensitive folders or files.",
        "tags": ["listing", "exposed"],
        "items": [
            _q("Index of parent directory", 'intitle:"index of" "parent directory"'),
            _q("Backup directories", 'intitle:"index of" "backup" | intitle:"index of" "backups" | intitle:"index of" "old"'),
            _q("Database dumps in listings", 'intitle:"index of" ("sql" | "db" | "dump" | "database")'),
            _q("Config in listings", 'intitle:"index of" ("config" | "conf" | ".env" | "env")'),
            _q("Source and uploads", 'intitle:"index of" ("src" | "uploads" | "files" | "private")'),
            _q("Git and SSH in listings", 'intitle:"index of" (".git" | ".ssh" | "passwd" | "keys")'),
            _q("Log directories", 'intitle:"index of" ("log" | "logs")'),
            _q("Document directories", 'intitle:"index of" ("docs" | "documents" | "pdf")'),
        ],
    },
    "config-files": {
        "title": "Exposed configuration files",
        "description": "Configuration, environment, Git and server setup files left publicly accessible.",
        "tags": ["config", "exposed"],
        "items": [
            _q("General config", "ext:xml | ext:conf | ext:cnf | ext:cfg | ext:ini | ext:reg | ext:inf | ext:rdp"),
            _q("YAML / TOML", "ext:yml | ext:yaml | ext:toml | ext:properties"),
            _q("Environment", "inurl:.env | inurl:.env.local | inurl:.env.production | ext:env"),
            _q("Git files", 'inurl:"/.git/config" | inurl:".git/HEAD" | inurl:".git/index"'),
            _q("Web server configs", "filetype:conf inurl:nginx | filetype:conf inurl:apache | inurl:.htaccess | inurl:.htpasswd"),
            _q("Application configs", "inurl:settings.py | inurl:application.properties | inurl:web.config | inurl:appsettings.json"),
            _q("Docker / Kubernetes", "inurl:docker-compose.yml | inurl:Dockerfile | inurl:kubeconfig | inurl:.docker/config.json"),
            _q("Cloud configs", "inurl:terraform.tfstate | inurl:terraform.tfvars | inurl:cloudformation.yaml | inurl:.aws/credentials"),
        ],
    },
    "databases": {
        "title": "Databases and dumps",
        "description": "Database files, dumps and database administration interfaces.",
        "tags": ["database", "exposed"],
        "items": [
            _q("SQL dumps", "ext:sql | ext:sql.gz | ext:dmp | ext:dump | inurl:backup.sql", severity="high"),
            _q("Database files", "ext:sqlite | ext:sqlite3 | ext:db | ext:mdb | ext:accdb | ext:dbf"),
            _q("phpMyAdmin", "intitle:phpMyAdmin | inurl:phpmyadmin/index.php | inurl:pma"),
            _q("Adminer / pgAdmin", "intitle:Adminer | inurl:adminer.php | intitle:pgAdmin | inurl:phppgadmin"),
            _q("Database error messages", 'intext:"You have an error in your SQL syntax" | intext:"mysql_fetch_array()" | intext:"ORA-00933" | intext:"PostgreSQL query failed"'),
            _q("NoSQL panels", 'intitle:"Mongo Express" | intitle:"CouchDB" | intitle:"Elasticsearch" | inurl:9200/_cat'),
            _q("Connection strings", 'intext:"jdbc:" | intext:"Data Source=" | intext:"Server=" intext:"Password="'),
            _q("Redis / Memcached", 'intitle:"Redis" inurl:redis | inurl:6379 | intitle:"Memcached"'),
        ],
    },
    "wordpress": {
        "title": "WordPress exposure",
        "description": "WordPress configuration, plugins, backups, uploads and debug files.",
        "tags": ["wordpress", "cms"],
        "items": [
            _q("WordPress paths", "inurl:wp-content | inurl:wp-includes | inurl:wp-json | inurl:wp-admin"),
            _q("WP config", "inurl:wp-config.php | inurl:wp-config.bak | inurl:wp-config.txt | inurl:wp-config.php~"),
            _q("Plugins and themes", "inurl:wp-content/plugins | inurl:wp-content/themes | inurl:wp-content/uploads"),
            _q("Backups", "ext:sql inurl:wp- | inurl:wp-content/backup | inurl:wp-content/uploads/backup"),
            _q("XML-RPC and login", "inurl:xmlrpc.php | inurl:wp-login.php | intitle:\"WordPress\" inurl:login"),
            _q("Debug and logs", "inurl:wp-content/debug.log | inurl:wp-content/uploads/*.log | intext:\"WP_DEBUG\" intext:true"),
            _q("Readme and version", "inurl:readme.html inurl:wordpress | inurl:license.txt inurl:wordpress"),
            _q("Old WordPress copies", 'inurl:wp- inurl:old | inurl:wordpress inurl:backup | intitle:"Index of" inurl:wp-content'),
        ],
    },
    "iot-devices": {
        "title": "IoT, routers and industrial devices",
        "description": "Routers, printers, NAS, VoIP, UPS and SCADA interfaces exposed to the internet.",
        "tags": ["iot", "admin", "scada"],
        "items": [
            _q("Routers", 'intitle:"RouterOS" | intitle:"MikroTik" | intitle:"OpenWrt" | intitle:"pfSense" | intitle:"NETGEAR" | intitle:"DD-WRT"'),
            _q("NAS devices", 'intitle:"Synology DiskStation" | intitle:"QNAP" | intitle:"WD My Cloud" | intitle:"TrueNAS" | intitle:"FreeNAS"'),
            _q("Printers", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"CUPS" | inurl:/ipp/print | intitle:"Lexmark"'),
            _q("VoIP", 'intitle:"Grandstream" | intitle:"Yealink" | intitle:"FreePBX" | intitle:"3CX" | intitle:"Asterisk" inurl:admin'),
            _q("UPS / power devices", 'intitle:"APC" inurl:login | intitle:"Eaton" | intitle:"UPS" inurl:status'),
            _q("Cameras", 'intitle:"Network Camera" | intitle:"Hikvision" | intitle:"Dahua" | inurl:view/index.shtml'),
            _q("Industrial systems", 'intitle:"SCADA" | intitle:"PLC" | intitle:"WAGO" | intitle:"Modbus" | intitle:"Siemens" inurl:portal'),
            _q("IoT dashboards", 'intitle:"Node-RED" | intitle:"Home Assistant" | intitle:"Grafana" inurl:login | intitle:"ThingsBoard"'),
        ],
    },
    "cloud-buckets": {
        "title": "Cloud storage and buckets",
        "description": "Open S3, Google Cloud, Azure, DigitalOcean and Firebase storage belonging to a target.",
        "tags": ["cloud", "bucket", "exposed"],
        "items": [
            _q("AWS S3", 'site:s3.amazonaws.com "{name}" | site:*.s3.amazonaws.com "{domain}" | site:s3.amazonaws.com "{domain}"', "target", "high"),
            _q("Google Cloud Storage", 'site:storage.googleapis.com "{name}" | site:storage.googleapis.com "{domain}"', "target", "high"),
            _q("Azure Blob", 'site:blob.core.windows.net "{name}" | site:blob.core.windows.net "{domain}"', "target", "high"),
            _q("DigitalOcean Spaces", 'site:digitaloceanspaces.com "{domain}" | site:digitaloceanspaces.com "{name}"', "target"),
            _q("Firebase", 'site:firebaseio.com "{name}" | intext:"firebaseio.com" "{name}"', "target"),
            _q("CloudFront", 'site:cloudfront.net "{name}" | site:cloudfront.net "{domain}"', "target"),
            _q("Open bucket listings (AWS)", 'intitle:"<ListBucketResult" | intext:"<ListBucketResult" intext:"s3.amazonaws.com"', "global", "high"),
            _q("Open bucket listings (GCP/Azure)", 'intitle:"<ListBucketResult" intext:"storage.googleapis.com" | intext:"<EnumerationResults" intext:"blob.core.windows.net"', "global"),
            _q("Shared cloud files", 'site:drive.google.com "{domain}" | site:docs.google.com "{domain}" | site:dropbox.com "{domain}"', "target"),
        ],
    },
    "source-code-leaks": {
        "title": "Source code and paste leaks",
        "description": "Code repositories, pastes and collaboration tools mentioning the target or leaking API keys.",
        "tags": ["source", "github", "paste", "osint"],
        "items": [
            _q("GitHub mentions", 'site:github.com "{domain}" | site:github.com "{name}"', "target"),
            _q("GitLab / Bitbucket", 'site:gitlab.com "{domain}" | site:bitbucket.org "{domain}"', "target"),
            _q("Pastes", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:rentry.co "{domain}" | site:justpaste.it "{domain}"', "target"),
            _q("Code sharing", 'site:ideone.com "{domain}" | site:codepen.io "{domain}" | site:jsfiddle.net "{domain}" | site:replit.com "{domain}"', "target"),
            _q("GitHub secrets", 'site:github.com "{domain}" password | site:github.com "{domain}" api_key | site:github.com "{domain}" secret', "target", "high"),
            _q("Trello / Notion / Atlassian", 'site:trello.com "{domain}" | site:notion.site "{domain}" | site:*.atlassian.net "{domain}"', "target"),
            _q("Source maps and bundles", 'inurl:js.map | inurl:bundle.js | inurl:main.js intext:"api"', "auto"),
            _q("Exposed source backups", "inurl:.php.bak | inurl:.jsp.bak | inurl:.aspx.bak | inurl:src/main/java", "auto"),
        ],
    },
    "login-pages": {
        "title": "Login pages",
        "description": "Authentication portals, sign-in pages and password reset forms.",
        "tags": ["login", "auth"],
        "items": [
            _q("Sign-in pages", 'inurl:login | inurl:signin | intitle:Login | intitle:"Sign in"'),
            _q("Auth endpoints", "inurl:auth | inurl:oauth | inurl:sso | inurl:saml | inurl:openid"),
            _q("Portals", "inurl:portal | inurl:userportal | inurl:memberlogin | inurl:loginpanel | inurl:dashboard"),
            _q("Password reset", "inurl:forgot-password | inurl:password-reset | intitle:\"Forgot Password\" | inurl:reset-password"),
            _q("Registration", "inurl:signup | inurl:register | intitle:Signup | intitle:Register"),
            _q("Webmail", "inurl:webmail | inurl:roundcube | inurl:squirrelmail | intitle:Zimbra"),
        ],
    },
}


def recipe_names() -> list[str]:
    return sorted(RECIPES)


def resolve_recipe_name(name: str) -> str | None:
    key = (name or "").strip().lower().replace(" ", "-").replace("_", "-")
    aliases = {
        "webcam": "webcams", "cameras": "webcams", "camera": "webcams", "ip-cameras": "webcams",
        "cctv": "webcams", "cams": "webcams",
        "city-cameras": "city-cameras", "citycameras": "city-cameras", "traffic-cameras": "city-cameras",
        "city-cams": "city-cameras", "traffic-cams": "city-cameras",
        "secrets": "exposed-secrets", "credentials": "exposed-secrets",
        "documents": "leaked-documents", "leaks": "leaked-documents", "confidential": "leaked-documents",
        "backups": "backup-files", "backup": "backup-files",
        "admin": "admin-logins", "logins": "login-pages", "login": "login-pages",
        "directories": "directory-listings", "listings": "directory-listings", "directory": "directory-listings",
        "config": "config-files", "configs": "config-files",
        "database": "databases", "db": "databases",
        "wp": "wordpress", "iot": "iot-devices", "devices": "iot-devices",
        "buckets": "cloud-buckets", "s3": "cloud-buckets", "cloud": "cloud-buckets",
        "source": "source-code-leaks", "code-leaks": "source-code-leaks", "github": "source-code-leaks",
        "pastes": "source-code-leaks", "paste": "source-code-leaks",
    }
    if key in RECIPES:
        return key
    return aliases.get(key)


def recipe_summary(name: str) -> dict:
    recipe = RECIPES[name]
    return {
        "name": name,
        "title": recipe["title"],
        "description": recipe["description"],
        "tags": list(recipe.get("tags") or []),
        "queries": len(recipe["items"]),
    }


def build_recipe_queries(names: list[str], target: str | None = None, keywords: list[str] | None = None) -> list[QueryItem]:
    """Builds validated QueryItems for one or more recipes."""
    items: list[QueryItem] = []
    seen: set[str] = set()
    for raw_name in names:
        name = resolve_recipe_name(raw_name)
        if not name:
            raise ValueError(f"Unknown preset: {raw_name}. Run 'dorkhit recipes' to list available presets.")
        recipe = RECIPES[name]
        for title, template, mode, severity in recipe["items"]:
            if mode == "target" and not target:
                continue
            if mode == "global" and target:
                continue
            query = template_substitute(template, target)
            if "{" in query and "}" in query:
                continue  # placeholder could not be filled (no target)
            if target and mode == "auto":
                query = apply_scope(query, target, "site")
            query = normalize_query_text(query)
            if not query or query in seen:
                continue
            if any(issue.level == "error" for issue in validate_query(query)):
                continue
            seen.add(query)
            items.append(QueryItem(
                query=query, source="recipe", dork_id=f"RECIPE:{name}", title=title,
                category=f"Preset: {recipe['title']}", severity=severity, mode=mode, tags=list(recipe.get("tags") or []),
            ))
    return items


__all__ = ["RECIPES", "recipe_names", "resolve_recipe_name", "recipe_summary", "build_recipe_queries"]
