"""DorkHit built-in dork catalog.

Categories follow a GHDB-like structure with broader coverage: file leaks,
credentials, cloud storage, DevOps panels, bug bounty and OSINT queries.
`mode` controls how a dork is scoped to a target: site -> site:target,
inurl -> inurl:target, global -> unchanged.
"""

from __future__ import annotations

from ..models import Dork

RAW: list[dict] = []


def D(
    title: str,
    query: str,
    category: str,
    mode: str = "site",
    tags: tuple[str, ...] = (),
    severity: str = "medium",
    quick: bool = False,
    profiles: tuple[str, ...] = (),
    description: str = "",
) -> None:
    if quick and "quick" not in profiles:
        profiles = tuple(profiles) + ("quick",)
    RAW.append({
        "title": title,
        "query": query,
        "category": category,
        "mode": mode,
        "tags": list(tags),
        "severity": severity,
        "profiles": list(profiles),
        "description": description,
    })


# ---------------------------------------------------------------------------
# 1) Directory Listings
# ---------------------------------------------------------------------------
CAT = "Directory Listings"
D("Directory listing - parent directory", 'intitle:"index of" "parent directory"', CAT, "site", ("listing",), "medium", quick=True)
for term, sev in [
    ("backup", "high"), ("backups", "high"), ("old", "low"), ("new", "low"),
    ("db", "high"), ("database", "high"), ("sql", "high"), ("dump", "high"),
    ("logs", "medium"), ("log", "medium"), ("config", "high"), ("conf", "medium"),
    ("backup files", "medium"), ("mail", "medium"), ("ftp", "medium"),
    ("private", "high"), ("secret", "high"), ("admin", "high"), ("cgi-bin", "medium"),
    ("uploads", "medium"), ("upload", "medium"), ("files", "low"), ("data", "low"),
    ("src", "medium"), ("source", "medium"), ("env", "high"), (".env", "high"),
    (".git", "critical"), (".svn", "high"), (".ssh", "critical"), ("passwd", "critical"),
    ("password", "high"), ("api", "high"), ("keys", "high"), ("docs", "low"),
    ("includes", "medium"), ("tmp", "low"), ("temp", "low"), ("test", "low"),
    ("vendor", "low"), ("node_modules", "low"), (".DS_Store", "medium"),
]:
    D(f'Directory listing - "{term}"', f'intitle:"index of" "{term}"', CAT, "site", ("listing", term.strip(".")), sev)
D("Directory listing - Turkish pages", 'intitle:"index of" "parent directory"', CAT, "global", ("listing",), "low",
  profiles=("osint",))
D("Directory listing - root directory", 'intitle:"index of" intext:"parent directory" intext:"backup"', CAT, "site", ("listing",), "medium")

# ---------------------------------------------------------------------------
# 2) Backups & Old Files
# ---------------------------------------------------------------------------
CAT = "Backups & Old Files"
D("Backup file extensions", "ext:bkf | ext:bkp | ext:bak | ext:old | ext:backup", CAT, "site", ("backup",), "high", quick=True)
D("Backup and archive extensions (broad)", "ext:bak | ext:backup | ext:old | ext:orig | ext:save | ext:swp | ext:swo | ext:tmp | ext:~", CAT, "site", ("backup",), "high")
D("Compressed archives", "ext:zip | ext:rar | ext:7z | ext:tar | ext:gz | ext:tgz | ext:bz2 | ext:xz", CAT, "site", ("backup", "archive"), "medium")
D("SQL backups", "ext:sql | ext:sql.gz | ext:sql.zip | ext:dmp | ext:dump", CAT, "site", ("backup", "database"), "critical", quick=True)
D("Database files", "ext:dbf | ext:mdb | ext:accdb | ext:sqlite | ext:sqlite3 | ext:db", CAT, "site", ("backup", "database"), "high")
D("Files with backup names", 'inurl:backup | inurl:backups | inurl:bak | inurl:old | inurl:copy | inurl:dump', CAT, "inurl", ("backup",), "medium")
D("Automatic backup names", 'inurl:".bak" | inurl:"_bak" | inurl:"-backup" | inurl:".old" | inurl:".orig"', CAT, "inurl", ("backup",), "medium")
D("Database backup names", 'inurl:backup.sql | inurl:dump.sql | inurl:database.sql | inurl:db.sql | inurl:backup.zip', CAT, "inurl", ("backup", "database"), "critical")
D("WordPress backup files", "ext:sql.gz | ext:sql.zip | inurl:wp-config.bak | inurl:wp-content/backup", CAT, "site", ("backup", "wordpress"), "high")
D("Old site copies", 'inurl:old | inurl:site_old | inurl:website_old | inurl:old_site | inurl:dev | inurl:staging', CAT, "inurl", ("backup", "staging"), "low")
D("Backup directory listings", 'intitle:"index of" inurl:/backup/ | intitle:"index of" inurl:/backups/', CAT, "inurl", ("backup", "listing"), "high")
D("Compressed source code", "ext:zip | ext:tar.gz | ext:rar", CAT, "site", ("backup", "source"), "low")
D("Editor temporary files", "ext:swp | ext:swo | ext:tmp | ext:bak | ext:orig", CAT, "site", ("backup",), "medium")
D("Config backups", "inurl:config.bak | inurl:web.config.bak | inurl:.env.bak | inurl:settings.py.bak", CAT, "inurl", ("backup", "config"), "high")
D("Log backups", "ext:log.1 | ext:log.old | ext:log.gz | inurl:access.log. | inurl:error.log.", CAT, "site", ("backup", "logs"), "medium")
add = D  # shorthand

# ---------------------------------------------------------------------------
# 3) Configuration & Secrets
# ---------------------------------------------------------------------------
CAT = "Configuration & Secrets"
D("Environment files (.env)", "ext:env | ext:env.local | inurl:.env | inurl:.env.production | inurl:.env.backup", CAT, "site", ("config", "secret", "env"), "critical", quick=True)
D("General configuration files", "ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg | ext:txt | ext:ora | ext:ini", CAT, "site", ("config",), "medium", quick=True)
D("YAML/TOML configurations", "ext:yml | ext:yaml | ext:toml | ext:properties | ext:prop", CAT, "site", ("config",), "medium")
D("JSON configuration and key files", "ext:json inurl:config | ext:json inurl:credentials | ext:json inurl:service-account | ext:json inurl:firebase", CAT, "site", ("config", "secret"), "high")
D(".git directory and config", 'inurl:"/.git" | inurl:".git/config" | inurl:".git/HEAD"', CAT, "inurl", ("config", "git", "secret"), "critical", quick=True)
D(".git index exposure", 'inurl:"/.git/index" | inurl:"/.git/logs" | inurl:"/.git/refs"', CAT, "inurl", ("config", "git"), "high")
D("SVN and Mercurial directories", 'inurl:"/.svn" | inurl:".svn/entries" | inurl:"/.hg"', CAT, "inurl", ("config", "source"), "high")
D(".htaccess and .htpasswd", 'inurl:".htaccess" | inurl:".htpasswd" | inurl:".htpasswd.bak"', CAT, "inurl", ("config", "secret"), "high")
D("Web server configurations", "filetype:conf inurl:nginx | filetype:conf inurl:apache | filetype:conf inurl:httpd | filetype:config apache", CAT, "site", ("config",), "medium")
D("SSH private keys", 'ext:pem | ext:key | inurl:id_rsa | inurl:id_dsa | inurl:id_ed25519 | inurl:authorized_keys', CAT, "site", ("secret", "ssh"), "critical")
D("SSH key headers", '"BEGIN RSA PRIVATE KEY" | "BEGIN OPENSSH PRIVATE KEY" | "BEGIN PRIVATE KEY" | "BEGIN DSA PRIVATE KEY"', CAT, "global", ("secret", "ssh"), "critical", profiles=("creds",))
D("AWS credentials", '"AWS_ACCESS_KEY_ID" | "aws_secret_access_key" | "AKIA" intext:secret', CAT, "global", ("secret", "cloud", "aws"), "critical", profiles=("creds",))
D("AWS configuration files", 'inurl:.aws/credentials | inurl:credentials intext:aws_access_key_id | ext:ini intext:aws_secret_access_key', CAT, "global", ("secret", "cloud", "aws"), "critical")
D("Google service account keys", '"type": "service_account" "private_key" filetype:json', CAT, "global", ("secret", "cloud", "gcp"), "critical", profiles=("creds",))
D("Firebase and Google API keys", '"AIza" "firebase" | intext:"api_key" intext:"AIza"', CAT, "global", ("secret", "api", "google"), "high")
D("Slack and webhook tokens", '"xoxb-" | "xoxp-" | "hooks.slack.com/services/"', CAT, "global", ("secret", "token"), "critical", profiles=("creds",))
D("GitHub tokens and keys", '"ghp_" | "github_pat_" | "gho_"', CAT, "global", ("secret", "token", "github"), "critical", profiles=("creds",))
D("Stripe and payment keys", '"sk_live_" | "rk_live_" | "pk_live_"', CAT, "global", ("secret", "payment"), "critical", profiles=("creds",))
D("Twilio, SendGrid and Mailgun keys", '"SG." intext:"sendgrid" | "AC" intext:"twilio" | "key-" intext:"mailgun"', CAT, "global", ("secret", "api"), "high")
D("WP-Cron and WordPress configuration", 'inurl:wp-config.php | inurl:wp-config.bak | inurl:wp-config.txt | inurl:wp-config.php~', CAT, "inurl", ("config", "wordpress", "secret"), "high", quick=True)
D("Container and orchestration secret files", 'inurl:.docker/config.json | inurl:docker-compose.yml | inurl:docker-compose.yaml | inurl:kubeconfig | inurl:.kube/config', CAT, "site", ("config", "docker", "secret"), "high")
D("PHP info and settings files", 'inurl:php.ini | inurl:phpinfo.php | ext:ini intext:display_errors', CAT, "site", ("config", "php"), "medium")
D("Possible password and secret files", 'inurl:passwd.txt | inurl:password.txt | inurl:secrets.txt | inurl:credentials.txt | inurl:secret.txt | inurl:htpasswd', CAT, "inurl", ("secret", "creds"), "high")
D("Apache/nginx user files", 'inurl:.htpasswd | inurl:.htaccess | inurl:auth.conf | inurl:basic_auth', CAT, "site", ("config", "secret"), "medium")
D("Terraform and infrastructure state files", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars | inurl:cloudformation.yaml', CAT, "site", ("config", "cloud", "secret"), "high")
D("CI/CD variable files", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:.travis.yml | inurl:.circleci/config.yml | inurl:.github/workflows', CAT, "site", ("config", "devops"), "medium")
D("Application settings files", 'inurl:settings.py | inurl:settings.json | inurl:application.properties | inurl:application.yml | inurl:appsettings.json | inurl:web.config', CAT, "site", ("config",), "medium")

# ---------------------------------------------------------------------------
# 4) Credentials
# ---------------------------------------------------------------------------
CAT = "Credentials"
D("Files containing passwords", 'intext:"password" (ext:txt | ext:log | ext:csv | ext:xls | ext:xlsx | ext:doc | ext:docx | ext:pdf)', CAT, "site", ("creds", "secret"), "critical", quick=True)
D("Text files with passwords/keys", 'intext:"password =" | intext:"password:" | intext:"passwd:" | intext:"pwd=" ext:log | ext:txt | ext:ini | ext:conf', CAT, "site", ("creds",), "high")
D("Username lists", 'ext:txt inurl:users | ext:csv inurl:users | ext:txt inurl:usernames | ext:txt inurl:emails', CAT, "site", ("creds", "osint"), "high")
D("Password lists", 'ext:txt inurl:passwords | ext:txt inurl:passlist | ext:txt inurl:wordlist | ext:txt inurl:rockyou', CAT, "site", ("creds",), "high")
D("Personal data files", 'ext:csv | ext:xls | ext:xlsx intext:"email" intext:"phone" | intext:"password" intext:"username"', CAT, "site", ("creds", "pii"), "high")
D("CSV database leaks", 'ext:csv ("email" | "password" | "username" | "telefon" | "sifre")', CAT, "site", ("creds", "pii"), "high")
D("Customer and employee lists", 'ext:xls | ext:xlsx | ext:csv ("musteri" | "calisan" | "personel" | "customer" | "employee" | "client")', CAT, "site", ("pii", "creds"), "medium")
D("Password reset and token URLs", 'inurl:reset-password | inurl:password-reset | inurl:set-password | inurl:token= | inurl:activation', CAT, "inurl", ("creds", "auth"), "medium")
D("JWT and bearer tokens", 'intext:"eyJ" intext:"Bearer" | intext:"Authorization: Bearer" | intext:"jsonwebtoken"', CAT, "site", ("creds", "token"), "high")
D("Files containing API keys", 'intext:"api_key" | intext:"apikey" | intext:"api_secret" | intext:"access_token" (ext:env | ext:js | ext:json | ext:yml | ext:txt | ext:conf)', CAT, "site", ("creds", "api"), "high")
D("Database connection strings", 'intext:"jdbc:" | intext:"mongodb://" | intext:"mysql://" | intext:"postgres://" | intext:"redis://" | intext:"Data Source="', CAT, "site", ("creds", "database"), "high")
D("Password hash files", 'inurl:passwd | inurl:shadow | intext:"$2y$" | intext:"$1$" ext:txt', CAT, "site", ("creds",), "high")
D("Chat and AI API keys", '"sk-" intext:"openai" | "sk-ant-" | "hf_" intext:"huggingface"', CAT, "global", ("creds", "api"), "high", profiles=("creds",))
D("Private key and certificate files", 'ext:p12 | ext:pfx | ext:jks | ext:keystore | ext:pem intext:"PRIVATE KEY"', CAT, "site", ("creds", "secret"), "high")
D("Passwords in config files", 'inurl:config intext:password | inurl:config intext:passwd | inurl:settings intext:password', CAT, "site", ("creds", "config"), "high")
D("FTP credentials", 'intext:"ftp://" intext:"@" | intext:"ftp_user" | intext:"ftp_password"', CAT, "site", ("creds",), "high")

# ---------------------------------------------------------------------------
# 5) Databases & Logs
# ---------------------------------------------------------------------------
CAT = "Databases & Logs"
D("Log files", "ext:log", CAT, "site", ("logs",), "medium", quick=True)
D("Access and error logs", 'inurl:access.log | inurl:error.log | inurl:debug.log | inurl:app.log | inurl:server.log', CAT, "inurl", ("logs",), "high")
D("Log file contents", '"PHP Warning" | "PHP Fatal error" | "Stack trace" | "Traceback (most recent call last)" ext:log', CAT, "site", ("logs", "errors"), "medium")
D("SQL error messages", 'intext:"sql syntax near" | intext:"syntax error has occurred" | intext:"incorrect syntax near" | intext:"unexpected end of SQL command" | intext:"Warning: mysql_connect()" | intext:"Warning: mysql_query()" | intext:"Warning: pg_connect()"', CAT, "site", ("errors", "sqli"), "high", quick=True)
D("MySQL error messages", 'intext:"You have an error in your SQL syntax" | intext:"mysql_fetch_array()" | intext:"mysql_num_rows()" | intext:"supplied argument is not a valid MySQL"', CAT, "site", ("errors", "sqli"), "medium")
D("PostgreSQL and MSSQL errors", 'intext:"PostgreSQL query failed" | intext:"pg_query()" | intext:"Microsoft OLE DB Provider for SQL Server" | intext:"Unclosed quotation mark after the character string"', CAT, "site", ("errors", "sqli"), "medium")
D("Oracle error messages", 'intext:"ORA-00933" | intext:"ORA-01756" | intext:"ORA-00921" | intext:"ORA-06512"', CAT, "site", ("errors", "sqli"), "medium")
D("phpMyAdmin installations", 'inurl:phpmyadmin | intitle:phpMyAdmin | inurl:pma | inurl:mysqladmin', CAT, "inurl", ("database", "admin"), "medium")
D("Adminer and management interfaces", 'inurl:adminer.php | intitle:Adminer | inurl:adminer | intitle:"phpPgAdmin" | intitle:"phpMyAdmin"', CAT, "inurl", ("database", "admin"), "medium")
D("phpinfo and environment info", 'ext:php intitle:phpinfo "published by the PHP Group"', CAT, "site", ("info", "php"), "medium", quick=True)
D("File upload directories", 'intitle:"index of" inurl:upload | intitle:"index of" inurl:uploads | intitle:"index of" inurl:files', CAT, "inurl", ("listing",), "medium")
D("Web server status pages", 'intitle:"Apache Status" | intitle:"Apache2 Ubuntu Default Page" | intitle:"Welcome to nginx" | intitle:"IIS Windows Server"', CAT, "site", ("info", "server"), "low")
D("Server status and statistics", 'inurl:server-status | inurl:server-info | intitle:"Apache Server Status" | inurl:nginx_status', CAT, "site", ("info", "server"), "medium")
D("Database management panels", 'intitle:"phpMyAdmin" inurl:index.php | intitle:"Mongo Express" | intitle:"CouchDB" | intitle:"Elasticsearch"', CAT, "global", ("database", "admin"), "medium", profiles=("admin",))
D("Elasticsearch and Kibana", 'intitle:"Kibana" inurl:app/kibana | intitle:"elastic" inurl:_cat/indices | inurl:9200/_cat', CAT, "site", ("database", "devops"), "medium")
D("Debug and stack traces", 'intext:"Fatal error" | intext:"Uncaught exception" | intext:"Whoops, looks like something went wrong" | intitle:"500 Internal Server Error"', CAT, "site", ("errors",), "low")

# ---------------------------------------------------------------------------
# 6) Documents
# ---------------------------------------------------------------------------
CAT = "Documents"
D("Office and document files", "ext:doc | ext:docx | ext:xls | ext:xlsx | ext:ppt | ext:pptx | ext:pdf | ext:odt | ext:rtf | ext:csv", CAT, "site", ("docs",), "medium")
D("PDF documents", "filetype:pdf", CAT, "site", ("docs",), "low")
D("Documents marked confidential", '"not for distribution" | "confidential" | "employee only" | "proprietary" | "top secret" | "classified" | "trade secret" | "internal use only" | "gizli" | "ozeldir"', CAT, "site", ("docs", "secret"), "high", quick=True)
D("Confidential documents by extension", '"confidential" | "gizli" | "internal use only" | "not for distribution" (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', CAT, "site", ("docs", "secret"), "high")
D("Invoices, contracts and proposals", '("fatura" | "sozlesme" | "teklif" | "invoice" | "contract" | "proposal") (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)', CAT, "site", ("docs", "osint"), "low")
D("CVs and job applications", '("ozgecmis" | "resume" | "curriculum vitae" | "CV") (ext:pdf | ext:doc | ext:docx)', CAT, "site", ("docs", "osint"), "low")
D("Documents with emails and phones", '("email" | "e-posta" | "telefon" | "phone" | "mobile") (ext:csv | ext:xls | ext:xlsx)', CAT, "site", ("docs", "pii"), "medium")
D("Technical drawings and CAD files", 'ext:dwg | ext:dxf | ext:step | ext:stp | ext:iges', CAT, "site", ("docs",), "low")
D("Presentation files", "filetype:pptx | filetype:ppt | filetype:odp", CAT, "site", ("docs",), "low")
D("Scanned documents", 'inurl:scan | inurl:belge | inurl:document | inurl:arsiv', CAT, "inurl", ("docs", "osint"), "low")
D("Backed-up documents", "ext:pdf.bak | ext:doc.bak | ext:xls.bak | ext:pdf~ | ext:doc~", CAT, "site", ("docs", "backup"), "medium")

# ---------------------------------------------------------------------------
# 7) Login & Admin Panels
# ---------------------------------------------------------------------------
CAT = "Login & Admin Panels"
D("Login pages", 'inurl:login | inurl:signin | intitle:Login | intitle:"Sign in" | inurl:auth', CAT, "site", ("admin", "login"), "medium")
D("Admin logins", 'inurl:admin | inurl:adminlogin | inurl:administrator | intitle:Admin | inurl:admin.php', CAT, "site", ("admin", "login"), "medium")
D("Admin panels", 'intitle:admin | intitle:"Admin Panel" | intitle:"Control Panel" | intitle:"Yonetim Paneli" | intitle:"Dashboard" inurl:admin', CAT, "site", ("admin",), "high", quick=True)
D("User portals", 'inurl:portal | inurl:userportal | inurl:memberlogin | inurl:loginpanel | inurl:cpanel | inurl:webmail', CAT, "site", ("admin", "login"), "low")
D("Forgot password pages", 'inurl:forgot | inurl:forgot-password | inurl:password-reset | intitle:"Forgot Password" | intitle:"Sifremi Unuttum"', CAT, "site", ("auth", "login"), "low")
D("Registration pages", 'inurl:signup | inurl:register | intitle:Signup | intitle:"Register" | inurl:kayit', CAT, "site", ("auth",), "low")
D("WordPress login and admin", 'inurl:wp-admin | inurl:wp-login.php | intitle:"WordPress" inurl:login', CAT, "site", ("admin", "wordpress"), "medium", quick=True)
D("phpMyAdmin logins", 'intitle:phpMyAdmin | intitle:"phpMyAdmin" inurl:index.php | inurl:phpmyadmin/index.php', CAT, "global", ("admin", "database"), "medium", profiles=("admin",))
D("Jira, Confluence and Atlassian", 'site:atlassian.net | inurl:jira/login | inurl:confluence/login | intitle:"Jira" | intitle:"Confluence"', CAT, "global", ("admin", "devops", "saas"), "low", profiles=("admin",))
D("Jenkins, GitLab and CI panels", 'intitle:"Dashboard [Jenkins]" | intitle:"GitLab" | intitle:"GitLab Community Edition" | inurl:/users/sign_in', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Grafana, Prometheus and monitoring", 'intitle:"Grafana" | intitle:"Prometheus Time Series Collection and Processing Server" | inurl:/graph/d/ | inurl:9090/graph', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Kibana and Elastic panels", 'intitle:"Kibana" | intitle:"Elastic" inurl:app/kibana | inurl:5601/app/kibana', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Docker, Portainer and Kubernetes panels", 'intitle:Portainer | intitle:"Kubernetes Dashboard" | inurl:8443/#!/login | intitle:"Rancher"', CAT, "global", ("admin", "devops", "cloud"), "medium", profiles=("admin",))
D("Router and device interfaces", 'intitle:"RouterOS" | intitle:"MikroTik" | intitle:"OpenWrt" | intitle:"pfSense" | intitle:"FortiGate" | intitle:"Sophos"', CAT, "global", ("admin", "iot", "network"), "medium", profiles=("admin",))
D("Camera and NVR interfaces", 'intitle:"Network Camera" | intitle:"Hikvision" | intitle:"Dahua" | intitle:"Live View" | inurl:view/index.shtml', CAT, "global", ("admin", "iot", "camera"), "high", profiles=("admin",))
D("Printer and scanner interfaces", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"Printer" inurl:hp/device | inurl:ipp', CAT, "global", ("admin", "iot"), "low", profiles=("admin",))
D("Tomcat and app server manager", 'intitle:"Tomcat Manager" | inurl:/manager/html | intitle:"JBoss" | inurl:jmx-console | intitle:"WebLogic"', CAT, "global", ("admin", "server"), "high", profiles=("admin",))
D("Spring Boot actuator", 'inurl:/actuator | inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/mappings', CAT, "site", ("admin", "api", "devops"), "high")
D("Swagger and API documentation", 'intitle:"Swagger UI" | inurl:swagger-ui.html | inurl:/swagger/index.html | inurl:/api-docs | inurl:/v2/api-docs | inurl:/openapi.json', CAT, "site", ("admin", "api"), "medium", quick=True)
D("GraphQL interfaces", 'inurl:graphql | inurl:graphiql | inurl:playground | intitle:"GraphiQL"', CAT, "site", ("api",), "medium")
D("Redmine, Trac and project panels", 'intitle:"Redmine" | intitle:"Trac" | inurl:/projects | intitle:"MantisBT"', CAT, "global", ("admin", "devops"), "low", profiles=("admin",))
D("Webmail and mail interfaces", 'intitle:"Roundcube Webmail" | intitle:"Webmail" | inurl:roundcube | inurl:squirrelmail | intitle:"Zimbra"', CAT, "global", ("admin", "mail"), "low", profiles=("admin",))
D("VPN and remote access panels", 'intitle:"GlobalProtect" | intitle:"Fortinet" | intitle:"SSL VPN" | inurl:/remote/login | inurl:/dana-na/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("Citrix and remote desktop", 'intitle:"Citrix" | inurl:/Citrix/StoreWeb | intitle:"Remote Desktop Web Access" | inurl:/RDWeb/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("NVR and DVR logins", 'intitle:"DVR" inurl:login | intitle:"NVR" inurl:login | inurl:/login.asp | intitle:"Web Viewer"', CAT, "global", ("admin", "iot", "camera"), "medium", profiles=("admin",))

# ---------------------------------------------------------------------------
# 8) Web Server & Error Messages / Info
# ---------------------------------------------------------------------------
CAT = "Web Server & Error Messages"
D("Apache server info", 'intitle:"Apache2 Debian Default Page" | intitle:"Apache HTTP Server Test Page" | "Apache Server at"', CAT, "site", ("server", "info"), "low")
D("IIS and Windows server info", 'intitle:"IIS Windows Server" | intitle:"Internet Information Services" | inurl:iisstart.htm', CAT, "site", ("server", "info"), "low")
D("Nginx default page", 'intitle:"Welcome to nginx!" | intitle:"Welcome to OpenResty!"', CAT, "global", ("server", "info"), "low")
D("PHP error messages", 'intext:"PHP Parse error" | intext:"PHP Warning" | intext:"PHP Fatal error" | intext:"on line" ext:php', CAT, "site", ("errors", "php"), "medium")
D("ASP.NET errors and tracing", 'intext:"Server Error in" "Application" | intext:"ASP.NET_SessionId" | intext:"__VIEWSTATE" | intext:"YSOD"', CAT, "site", ("errors", "aspnet"), "medium")
D("Django and Python errors", 'intext:"DisallowedHost at" | intext:"Traceback (most recent call last)" intext:"django" | intext:"DEBUG = True"', CAT, "site", ("errors", "python"), "high")
D("Ruby on Rails errors", 'intext:"Rails.root:" | intext:"ActionController::RoutingError" | intext:"ActiveRecord::RecordNotFound"', CAT, "site", ("errors", "rails"), "medium")
D("Java errors and stack traces", 'intext:"java.lang.NullPointerException" | intext:"org.springframework" intext:"Exception" | intext:"HTTP Status 500"', CAT, "site", ("errors", "java"), "low")
D("Path disclosure", 'intext:"Warning: include(" | intext:"Warning: require(" | intext:"Fatal error: require_once()" | intext:"failed to open stream:"', CAT, "site", ("errors", "lfi"), "medium")
D("Debug mode and environment info", 'intext:"DEBUG=True" | intext:"APP_DEBUG=true" | intitle:"Whoops!" | intext:"An application error occurred on the server"', CAT, "site", ("errors", "config"), "high")

# ---------------------------------------------------------------------------
# 9) Devices & IoT
# ---------------------------------------------------------------------------
CAT = "Devices & IoT"
D("Network and router interfaces", 'intitle:"RouterOS" | intitle:"MikroTik RouterOS" | intitle:"pfSense" | intitle:"OpenWrt" | intitle:"DD-WRT" | intitle:"NETGEAR"', CAT, "global", ("iot", "network"), "medium")
D("IP cameras", 'intitle:"Network Camera" | inurl:/view/view.shtml | inurl:/cgi-bin/mjpg | intitle:"IP Camera" | intitle:"Axis"', CAT, "global", ("iot", "camera"), "high")
D("Hikvision and Dahua", 'intitle:"Hikvision" | intitle:"Dahua" | inurl:/doc/page/login.asp | inurl:/RPC2_Login', CAT, "global", ("iot", "camera"), "high")
D("Printers", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"CUPS" | inurl:/printers | intitle:"Lexmark"', CAT, "global", ("iot", "printer"), "low")
D("Industrial control systems", 'intitle:"SCADA" | intitle:"PLC" | intitle:"Siemens" inurl:portal | intitle:"WAGO" | intitle:"Modbus"', CAT, "global", ("iot", "ics"), "high", profiles=("osint", "admin"))
D("NAS and storage devices", 'intitle:"Synology DiskStation" | intitle:"QNAP" | intitle:"WD My Cloud" | intitle:"TrueNAS" | intitle:"FreeNAS"', CAT, "global", ("iot", "storage"), "medium")
D("Printer and scanner web interface", 'intitle:"HP" inurl:hp/device | inurl:/ipp/print | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("Printer and scanner interfaces (brands)", 'intitle:"HP LaserJet" | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("UPS and power devices", 'intitle:"APC" inurl:login | intitle:"Eaton" | intitle:"UPS" inurl:status | intitle:"Tripp Lite"', CAT, "global", ("iot",), "medium")
D("VoIP and phone systems", 'intitle:"Grandstream" | intitle:"Yealink" | intitle:"FreePBX" | intitle:"Asterisk" inurl:admin | intitle:"3CX"', CAT, "global", ("iot", "voip"), "medium")

# ---------------------------------------------------------------------------
# 10) Cloud & Storage
# ---------------------------------------------------------------------------
CAT = "Cloud & Storage"
D("Amazon S3 buckets (by target name)", 'site:s3.amazonaws.com "{name}" | site:*.s3.amazonaws.com "{domain}" | site:s3.amazonaws.com "{domain}"', CAT, "global", ("cloud", "aws", "bucket"), "high", quick=True)
D("Amazon S3 open bucket listing", 'intitle:"index of" "s3.amazonaws.com" | inurl:s3.amazonaws.com inurl:index', CAT, "global", ("cloud", "aws", "listing"), "medium", profiles=("exposed",))
D("Google Cloud Storage buckets", 'site:storage.googleapis.com "{name}" | site:storage.googleapis.com "{domain}"', CAT, "global", ("cloud", "gcp", "bucket"), "high")
D("Google Cloud Storage listing", 'intitle:"index of" "storage.googleapis.com" | inurl:storage.googleapis.com inurl:xml', CAT, "global", ("cloud", "gcp", "listing"), "medium", profiles=("exposed",))
D("Azure Blob Storage", 'site:blob.core.windows.net "{name}" | site:blob.core.windows.net "{domain}"', CAT, "global", ("cloud", "azure", "bucket"), "high")
D("DigitalOcean Spaces", 'site:digitaloceanspaces.com "{domain}" | site:digitaloceanspaces.com "{name}"', CAT, "global", ("cloud", "bucket"), "medium")
D("Firebase and databases", 'site:firebaseio.com "{name}" | inurl:firebaseio.com | intitle:"Firebase" inurl:database', CAT, "global", ("cloud", "firebase"), "medium")
D("CloudFront and CDN distributions", 'site:cloudfront.net "{name}" | site:cloudfront.net "{domain}"', CAT, "global", ("cloud", "cdn"), "low")
D("Cloud storage files", 'inurl:dropbox.com/s | inurl:drive.google.com/file | inurl:onedrive.live.com | inurl:docs.google.com/document', CAT, "global", ("cloud", "osint"), "low", profiles=("osint",))
D("Google Drive and Docs shares", 'site:docs.google.com "{domain}" | site:drive.google.com "{domain}"', CAT, "global", ("cloud", "osint"), "medium", profiles=("osint",))
D("Cloud configuration and state files", 'inurl:.s3.amazonaws.com intext:list-type=2 | inurl:blob.core.windows.net intext:comp=list', CAT, "global", ("cloud", "bucket"), "medium", profiles=("exposed",))
D("Open bucket indexes", 'intitle:"index of" inurl:s3 | intitle:"index of" inurl:storage.googleapis.com | intitle:"index of" inurl:blob.core.windows.net', CAT, "global", ("cloud", "listing"), "medium", profiles=("exposed",))

# ---------------------------------------------------------------------------
# 11) DevOps & Infrastructure
# ---------------------------------------------------------------------------
CAT = "DevOps & Infrastructure"
D("Jenkins panels and jobs", 'intitle:"Dashboard [Jenkins]" | inurl:jenkins | inurl:/job/ | intitle:"Jenkins"', CAT, "site", ("devops", "admin"), "medium")
D("Grafana dashboards", 'intitle:"Grafana" | inurl:/d/ | inurl:/graph/ | inurl:login intext:Grafana', CAT, "site", ("devops", "admin"), "medium")
D("Kibana and Elasticsearch", 'intitle:"Kibana" | inurl:app/kibana | inurl:_plugin/kibana | inurl:9200/_cat/indices', CAT, "site", ("devops", "database"), "medium")
D("Prometheus and metrics", 'intitle:"Prometheus Time Series Collection and Processing Server" | inurl:9090/graph | inurl:9090/targets | intext:"Prometheus" inurl:metrics', CAT, "site", ("devops",), "medium")
D("Docker and Portainer", 'intitle:Portainer | inurl:portainer | intitle:"Docker" inurl:containers | inurl:2375/version | inurl:2375/containers/json', CAT, "site", ("devops", "docker"), "medium")
D("Kubernetes panels and API", 'intitle:"Kubernetes Dashboard" | inurl:api/v1/namespaces | inurl:kubernetes | intext:"kubeconfig"', CAT, "site", ("devops", "k8s"), "medium")
D("Swagger, OpenAPI and API docs", 'inurl:swagger | inurl:swagger-ui | inurl:api-docs | inurl:openapi.json | inurl:swagger.json | inurl:redoc', CAT, "site", ("api", "devops"), "medium")
D("GraphQL endpoints", 'inurl:graphql | inurl:graphiql | inurl:__graphql | inurl:altair', CAT, "site", ("api",), "medium")
D("Traefik dashboard", 'intitle:traefik inurl:8080/dashboard | intitle:"Traefik" inurl:dashboard', CAT, "site", ("devops",), "low")
D("SonarQube, Nexus and Artifactory", 'intitle:"SonarQube" | intitle:"Nexus Repository Manager" | intitle:"JFrog" | inurl:/artifactory/', CAT, "global", ("devops", "admin"), "low", profiles=("devops",))
D("RabbitMQ, Redis and MQ panels", 'intitle:"RabbitMQ Management" | intitle:"Redis" inurl:redis | intitle:"Kafka" inurl:kafka | inurl:15672/', CAT, "global", ("devops", "database"), "medium", profiles=("admin",))
D("Spring Boot actuator endpoints", 'inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/health | inurl:/actuator/mappings | inurl:/jolokia/', CAT, "site", ("devops", "api", "java"), "high")
D("CI/CD and pipeline files", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:docker-compose.yml | inurl:docker-compose.yaml', CAT, "site", ("devops", "config"), "low")
D("Kubernetes and Docker secret files", 'inurl:.docker/config.json | inurl:.kube/config | inurl:kubeconfig | inurl:docker.sock', CAT, "site", ("devops", "secret"), "high")
D("Terraform state files", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars', CAT, "site", ("devops", "cloud", "secret"), "high")
D("Jupyter notebook servers", 'intitle:"Jupyter Notebook" | inurl:/tree? | intitle:"Jupyter" inurl:login | inurl:8888/tree', CAT, "global", ("devops", "admin"), "medium", profiles=("admin",))
D("Code quality and repo panels", 'intitle:"Gitea" | intitle:"Gogs" | intitle:"Bitbucket" | intitle:"Phabricator" | intitle:"Gerrit"', CAT, "global", ("devops", "admin"), "low", profiles=("admin",))
D("Message queue and cache panels", 'intitle:"Celery" | intitle:"Flower" | inurl:flower | intitle:"Memcached" | intitle:"CouchDB"', CAT, "global", ("devops",), "low", profiles=("admin",))

# ---------------------------------------------------------------------------
# 12) Source Code & Leaks
# ---------------------------------------------------------------------------
CAT = "Source Code & Leaks"
D("Target code on GitHub", 'site:github.com "{domain}" | site:github.com "{name}"', CAT, "global", ("source", "github", "osint"), "medium", quick=True)
D("GitLab and Bitbucket code", 'site:gitlab.com "{domain}" | site:bitbucket.org "{domain}" | site:github.com "{domain}" password', CAT, "global", ("source", "osint"), "medium")
D("Target on paste sites", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:justpaste.it "{domain}" | site:rentry.co "{domain}" | site:controlc.com "{domain}"', CAT, "global", ("source", "osint", "paste"), "medium")
D("Target on code sharing sites", 'site:ideone.com "{domain}" | site:codepen.io "{domain}" | site:jsfiddle.net "{domain}" | site:replit.com "{domain}" | site:gist.github.com "{domain}"', CAT, "global", ("source", "osint"), "medium")
D("Target on StackOverflow and forums", 'site:stackoverflow.com "{domain}" | site:serverfault.com "{domain}" | site:superuser.com "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Target on Forgejo/Gitea", 'site:gitea.com "{domain}" | site:codeberg.org "{domain}" | site:sourceforge.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Exposed source code files", 'inurl:src/main/java | inurl:src/app | inurl:.php.bak | inurl:.jsp.bak | inurl:.aspx.bak', CAT, "site", ("source", "backup"), "low")
D("Source maps and bundle files", 'inurl:.map | inurl:webpack | inurl:bundle.js.map', CAT, "site", ("source",), "low")
D("Passwords in config and source files", 'inurl:config intext:password | inurl:settings intext:password | inurl:.env intext:password', CAT, "site", ("source", "creds"), "high")
D("Target documentation and wiki pages", 'site:readthedocs.io "{name}" | site:notion.site "{domain}" | site:confluence.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Target Trello and project boards", 'site:trello.com "{domain}" | site:trello.com "{name}" | site:*.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Google Docs and Sheets leaks", 'site:docs.google.com "{domain}" | site:docs.google.com "{name}" | site:drive.google.com "{domain}"', CAT, "global", ("source", "osint"), "medium")

# ---------------------------------------------------------------------------
# 13) OSINT & Social
# ---------------------------------------------------------------------------
CAT = "OSINT & Social"
D("LinkedIn employees", 'site:linkedin.com/in "{domain}" | site:linkedin.com/company "{name}" | site:linkedin.com "at {name}"', CAT, "global", ("osint", "social"), "low")
D("Social media accounts", 'site:twitter.com "{name}" | site:x.com "{name}" | site:instagram.com "{name}" | site:facebook.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("YouTube and video content", 'site:youtube.com "{domain}" | site:youtube.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("Reddit and forum discussions", 'site:reddit.com "{domain}" | site:reddit.com "{name}" | site:news.ycombinator.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("Email addresses", '"{domain}" "@{domain}" email | "{domain}" intext:"@" ext:txt | "{domain}" intext:"@{domain}"', CAT, "global", ("osint", "email"), "medium")
D("Phone numbers", '"{domain}" ("telefon" | "phone" | "tel:") | intext:"+90" "{domain}"', CAT, "global", ("osint", "pii"), "low")
D("Email address lists", 'ext:csv | ext:xls | ext:xlsx intext:"@{domain}"', CAT, "global", ("osint", "email", "pii"), "high")
D("Files mentioning the target domain", 'intext:"{domain}" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx) -site:{domain}', CAT, "global", ("osint", "docs"), "low")
D("Company and financial information", '"{name}" ("vergi" | "ticaret sicil" | "annual report" | "financial statement" | "yatirimci") (ext:pdf | ext:xls | ext:doc)', CAT, "global", ("osint", "finance"), "low")
D("Job postings and tech stack", '"{name}" (site:kariyer.net | site:linkedin.com/jobs | site:indeed.com | site:glassdoor.com)', CAT, "global", ("osint",), "low")
D("Leaked data and breach mentions", '"{domain}" ("breach" | "leak" | "leaked" | "sizinti" | "dump" | "combolist")', CAT, "global", ("osint", "breach", "creds"), "medium")
D("Social media and username search", '"{name}" ("instagram" | "twitter" | "github" | "linkedin") -site:{domain}', CAT, "global", ("osint", "social"), "low")
D("Target mobile applications", 'site:play.google.com "{name}" | site:apps.apple.com "{name}"', CAT, "global", ("osint", "mobile"), "low")
D("Target subdomains (global)", 'site:*.{domain} -site:www.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Target sub-subdomains", 'site:*.*.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Target file servers", 'site:*.{domain} (intitle:"index of" | inurl:ftp | inurl:files | inurl:download)', CAT, "global", ("osint", "listing"), "medium")

# ---------------------------------------------------------------------------
# 14) Web Vulnerabilities & Bug Bounty
# ---------------------------------------------------------------------------
CAT = "Web Vulnerabilities & Bug Bounty"
D("Open redirects", 'inurl:redir | inurl:url= | inurl:redirect | inurl:return | inurl:returnUrl | inurl:next= | inurl:dest= | inurl:continue=', CAT, "site", ("bugbounty", "redirect"), "medium")
D("Candidate SQL injection parameters", 'inurl:.php?id= | inurl:.asp?id= | inurl:.jsp?id= | inurl:?id= | inurl:?cat= | inurl:?product=', CAT, "site", ("bugbounty", "sqli"), "medium")
D("LFI and file path parameters", 'inurl:file= | inurl:page= | inurl:path= | inurl:include= | inurl:dir= | inurl:template= | inurl:view=', CAT, "site", ("bugbounty", "lfi"), "medium")
D("File upload endpoints", 'inurl:upload | inurl:uploadfile | inurl:fileupload | inurl:upload.php | inurl:upload.aspx | intitle:"Upload"', CAT, "site", ("bugbounty", "upload"), "low")
D("Install and setup files", 'inurl:install | inurl:setup | inurl:upgrade | inurl:readme | inurl:license | inurl:changelog', CAT, "site", ("bugbounty", "info"), "low")
D("Backup and source files (web)", 'inurl:.bak | inurl:.old | inurl:.orig | inurl:backup | inurl:copy | inurl:temp', CAT, "site", ("bugbounty", "backup"), "medium")
D("Apache Struts and Java endpoints", 'ext:action | ext:struts | ext:do | inurl:.action | inurl:struts2', CAT, "site", ("bugbounty", "java"), "medium")
D("WSDL and SOAP services", 'inurl:wsdl | inurl:asmx?wsdl | inurl:svc?wsdl | inurl:service?wsdl | ext:wsdl', CAT, "site", ("bugbounty", "api"), "low")
D("API and developer endpoints", 'inurl:/api/ | inurl:/v1/ | inurl:/v2/ | inurl:apikey | inurl:api-key | inurl:token', CAT, "site", ("bugbounty", "api"), "medium")
D("WebSocket and config endpoints", 'inurl:socket.io | inurl:/ws | inurl:websocket | inurl:graphql', CAT, "site", ("bugbounty", "api"), "low")
D("CORS and crossdomain configuration", 'inurl:crossdomain.xml | inurl:clientaccesspolicy.xml | intext:"Access-Control-Allow-Origin"', CAT, "site", ("bugbounty", "config"), "low")
D("Robots, sitemap and security files", 'inurl:robots.txt | inurl:sitemap.xml | inurl:.well-known/security.txt | inurl:humans.txt', CAT, "site", ("bugbounty", "info"), "low")
D("Source code and comment traces", 'intext:"TODO" | intext:"FIXME" | intext:"password" (ext:js | ext:map | ext:bak | ext:txt)', CAT, "site", ("bugbounty", "source"), "low")
D("PHP info and test files", 'inurl:phpinfo.php | inurl:test.php | inurl:info.php | inurl:debug.php | inurl:adminer.php', CAT, "site", ("bugbounty", "php"), "medium")
D("SSRF and URL parameters", 'inurl:url= | inurl:uri= | inurl:link= | inurl:src= | inurl:dest= | inurl:redirect=', CAT, "site", ("bugbounty", "ssrf"), "low")
D("XSS and reflection parameters", 'inurl:q= | inurl:search= | inurl:query= | inurl:s= | inurl:keyword= | inurl:message=', CAT, "site", ("bugbounty", "xss"), "low")
D("IDOR and object references", 'inurl:id= | inurl:user= | inurl:uid= | inurl:account= | inurl:profile= | inurl:order=', CAT, "site", ("bugbounty", "idor"), "low")
D("Download and report endpoints", 'inurl:download | inurl:export | inurl:report | inurl:pdf | inurl:print', CAT, "site", ("bugbounty",), "low")
D("Vulnerable legacy components", 'inurl:wp-content/plugins | inurl:wp-content/themes | inurl:components/com_ | inurl:modules/mod_ | inurl:typo3conf', CAT, "site", ("bugbounty", "cms"), "medium")
D("Joomla and Drupal traces", 'inurl:index.php?option=com_ | inurl:components/com_ | inurl:sites/default/files | inurl:misc/drupal.js', CAT, "site", ("bugbounty", "cms"), "low")
D("WordPress traces", 'inurl:wp-content | inurl:wp-includes | inurl:wp-json | inurl:xmlrpc.php | inurl:wp-config', CAT, "site", ("bugbounty", "wordpress"), "low")
D("FortiGate, Citrix and VPN traces", 'intitle:"FortiGate" | intitle:"Citrix Gateway" | intitle:"Pulse Secure" | intitle:"GlobalProtect"', CAT, "global", ("bugbounty", "network"), "low", profiles=("bugbounty",))
D("Open directory and file listing (web)", 'intitle:"index of" inurl:admin | intitle:"index of" inurl:backup | intitle:"index of" inurl:config', CAT, "inurl", ("bugbounty", "listing"), "medium")
D("GraphQL introspection and API", 'inurl:graphql?query= | inurl:graphiql | inurl:playground | intext:"GraphQL"', CAT, "site", ("bugbounty", "api"), "low")
D("Mobile and manifest files", 'inurl:assetlinks.json | inurl:apple-app-site-association | inurl:.well-known | inurl:manifest.json', CAT, "site", ("bugbounty",), "low")
D("Critical configuration leaks", 'ext:env | ext:ini | ext:conf | ext:cfg | ext:yml | ext:yaml | ext:json inurl:config', CAT, "site", ("bugbounty", "config"), "high", quick=True)
D("Source maps and hidden keys", 'inurl:main.js | inurl:app.js | inurl:bundle.js intext:"apiKey" | intext:"secret"', CAT, "site", ("bugbounty", "api", "secret"), "low")
D("Open metrics and monitoring endpoints", 'inurl:metrics | inurl:healthz | inurl:actuator/health | inurl:debug/vars | inurl:status', CAT, "site", ("bugbounty", "devops"), "low")

# ---------------------------------------------------------------------------
# 15) Network & Infrastructure Info
# ---------------------------------------------------------------------------
CAT = "Network & Infrastructure Info"
D("Target certificates and domain records", 'site:crt.sh "{domain}" | site:search.censys.io "{domain}" | site:shodan.io "{domain}"', CAT, "global", ("osint", "network"), "low")
D("Target IP and infrastructure traces", 'intext:"{domain}" (intext:"nameserver" | intext:"DNS" | intext:"A record" | intext:"MX record")', CAT, "global", ("osint", "network"), "low")
D("Target MX and TXT records", '"{domain}" ("MX" | "TXT" | "SPF" | "DKIM" | "DMARC")', CAT, "global", ("osint", "email"), "low")
D("Target CDN and proxy traces", '"{domain}" ("cloudflare" | "akamai" | "fastly" | "cloudfront" | "incaprule")', CAT, "global", ("osint", "network"), "low")
D("Technologies used by the target", 'site:builtwith.com "{domain}" | site:wappalyzer.com "{domain}" | site:stackshare.io "{name}"', CAT, "global", ("osint", "tech"), "low")
D("Target leaked credentials (dehash)", '"{domain}" ("dehashed" | "haveibeenpwned" | "leakcheck" | "snusbase" | "combolist")', CAT, "global", ("osint", "breach"), "medium")
D("Secrets in target code repositories", '"{domain}" ("api_key" | "apikey" | "secret" | "password" | "token") site:github.com', CAT, "global", ("osint", "secret", "github"), "high")
D("Target location and contact info", '"{name}" ("adres" | "address" | "merkez" | "headquarters" | "contact")', CAT, "global", ("osint",), "low")
D("Target social media and news", '"{name}" ("haber" | "news" | "press release" | "basin" | "duyuru")', CAT, "global", ("osint", "news"), "low")
D("Target mobile app and API keys", '"{domain}" ("google-services.json" | "GoogleService-Info.plist" | "API_KEY")', CAT, "global", ("osint", "secret", "mobile"), "medium")

# ---------------------------------------------------------------------------
# 16) Modern Web & JS Leaks
# ---------------------------------------------------------------------------
CAT = "Modern Web & JS Leaks"
D("API keys in JS bundles", 'intext:"apiKey" | intext:"api_key" | intext:"API_KEY" | intext:"clientSecret" ext:js -site:github.com', CAT, "site", ("secret", "js", "api"), "high", quick=True)
D("Secrets in JS bundles", 'intext:"secret" | intext:"token" | intext:"password" inurl:main.js | inurl:app.js | inurl:bundle.js', CAT, "site", ("secret", "js"), "high")
D("Source maps (.map)", "ext:map inurl:static/js | inurl:assets/js | inurl:dist | inurl:js", CAT, "site", ("js", "source"), "medium", quick=True)
D("Next.js data and environment traces", 'intext:"__NEXT_DATA__" | intext:"NEXT_PUBLIC_" | inurl:_next/static', CAT, "site", ("js", "nextjs"), "medium")
D("Vite and React environment variables", 'intext:"VITE_" | intext:"REACT_APP_" | intext:"import.meta.env" ext:js', CAT, "site", ("js", "config"), "medium")
D("Angular and Vue configuration traces", 'intext:"ng-version" | intext:"window.__INITIAL_STATE__" | intext:"__NUXT__" | inurl:runtime.js', CAT, "site", ("js",), "low")
D("Supabase keys and URLs", 'intext:"supabase.co" intext:"anon" | intext:"SUPABASE_URL" | intext:"SUPABASE_ANON_KEY"', CAT, "site", ("secret", "cloud", "supabase"), "high")
D("Firebase configuration leak", 'intext:"firebaseConfig" | intext:"apiKey" intext:"authDomain" | intext:"projectId" intext:"storageBucket"', CAT, "site", ("secret", "cloud", "firebase"), "high")
D("GraphQL introspection and playground", 'inurl:graphql?query= | inurl:graphiql | inurl:altair | inurl:playground | intext:"GraphQL introspection"', CAT, "site", ("api", "graphql"), "medium")
D("Open .well-known configurations", 'inurl:.well-known/openid-configuration | inurl:.well-known/oauth-authorization-server | inurl:.well-known/assetlinks.json | inurl:.well-known/security.txt', CAT, "site", ("api", "config"), "low")
D("Passwords in source code comments", 'intext:"// password" | intext:"// secret" | intext:"/* password" | intext:"TODO" intext:"password" ext:js', CAT, "site", ("js", "creds"), "medium")
D("Frontend configuration files", 'inurl:.env.production | inurl:.env.development | inurl:.env.local | inurl:config.js | inurl:env.js', CAT, "site", ("config", "js"), "high")
D("Webpack stats and manifests", 'inurl:webpack-stats.json | inurl:asset-manifest.json | inurl:manifest.json inurl:static | inurl:stats.json', CAT, "site", ("js", "info"), "low")
D("API endpoints inside JS", 'intext:"/api/v1/" | intext:"/api/v2/" | intext:"Authorization: Bearer" | intext:"X-API-Key" ext:js', CAT, "site", ("api", "js"), "medium")
D("Exposed JavaScript source files", 'inurl:js/config.js | inurl:js/settings.js | inurl:js/env.js | inurl:js/constants.js | inurl:js/secrets.js', CAT, "site", ("js", "secret"), "medium")
D("Service worker and push keys", 'inurl:service-worker.js | inurl:sw.js | intext:"applicationServerKey" | intext:"firebase-messaging-sw.js"', CAT, "site", ("js",), "low")

# ---------------------------------------------------------------------------
# 17) Identity & Tokens (JWT/OAuth)
# ---------------------------------------------------------------------------
CAT = "Identity & Tokens (JWT/OAuth)"
D("JWT token examples", 'intext:"eyJhbGciOi" | intext:"eyJ0eXAiOiJKV1Qi" | intext:"jsonwebtoken"', CAT, "site", ("creds", "jwt"), "high", quick=True)
D("Bearer and Authorization headers", 'intext:"Authorization: Bearer " | intext:"Bearer eyJ" | intext:"access_token" intext:"refresh_token"', CAT, "site", ("creds", "token"), "high")
D("OAuth client secret files", 'intext:"client_secret" | intext:"CLIENT_SECRET" | intext:"oauth_client_secret"', CAT, "site", ("creds", "oauth"), "high")
D("OAuth callback and authorize URLs", 'inurl:oauth/authorize | inurl:oauth2/callback | inurl:redirect_uri= | inurl:response_type=code', CAT, "site", ("oauth", "api"), "low")
D("OpenID and JWKS keys", 'inurl:jwks.json | inurl:openid-configuration | intext:"issuer" intext:"jwks_uri"', CAT, "site", ("oauth", "config"), "medium")
D("SAML and SSO configurations", 'inurl:saml/metadata | inurl:sso/saml | intext:"AssertionConsumerService" | intext:"entityID"', CAT, "site", ("oauth", "sso"), "low")
D("Okta, Auth0 and Azure AD traces", 'site:okta.com "{name}" | site:auth0.com "{name}" | intext:"login.microsoftonline.com" intext:"tenant"', CAT, "global", ("oauth", "saas"), "low")
D("Password reset and activation tokens", 'inurl:reset?token= | inurl:password/reset/ | inurl:activate?token= | inurl:invite?token=', CAT, "site", ("creds", "token"), "medium")
D("Session and cookie leaks", 'intext:"PHPSESSID=" | intext:"JSESSIONID=" | intext:"connect.sid=" | intext:"sessionid=" ext:log | ext:txt', CAT, "site", ("creds", "session"), "high")
D("TOTP and MFA secrets", 'intext:"otpauth://totp/" | intext:"TOTP_SECRET" | intext:"MFA_SECRET" | intext:"two_factor_secret"', CAT, "site", ("creds", "secret"), "high")
D("Credential JSON files", 'inurl:credentials.json | inurl:auth.json | inurl:tokens.json | inurl:secrets.json | inurl:accounts.json', CAT, "site", ("creds", "config"), "high")
D("LDAP and Active Directory credentials", 'intext:"ldap://" | intext:"LDAP_BIND_DN" | intext:"ldap_password" | intext:"ActiveDirectory" intext:"password"', CAT, "site", ("creds",), "high")
D("Certificate and private key files", 'ext:pem | ext:p12 | ext:pfx | ext:key intext:"PRIVATE KEY" | intext:"BEGIN CERTIFICATE"', CAT, "site", ("creds", "secret"), "high")

# ---------------------------------------------------------------------------
# 18) Kubernetes, Docker & CI/CD
# ---------------------------------------------------------------------------
CAT = "Kubernetes, Docker & CI/CD"
D("Kubeconfig and service account tokens", 'inurl:.kube/config | inurl:kubeconfig | inurl:service-account-token | intext:"kind: Secret" intext:"token:"', CAT, "site", ("k8s", "devops", "secret"), "high")
D("Kubernetes manifest and secret files", 'inurl:k8s/secret | inurl:kubernetes/secret | inurl:helm/values.yaml | inurl:values-secret.yaml | intext:"kind: Secret"', CAT, "site", ("k8s", "config"), "medium")
D("Kubernetes dashboard and API", 'intitle:"Kubernetes Dashboard" | inurl:api/v1/namespaces | inurl:api/v1/pods | inurl:apis/apps/v1', CAT, "site", ("k8s", "admin"), "medium")
D("Docker configuration and registry", 'inurl:.docker/config.json | inurl:docker-compose.yml | inurl:docker-compose.yaml | inurl:Dockerfile | inurl:.dockercfg', CAT, "site", ("docker", "config"), "medium")
D("Docker API and Portainer", 'inurl:2375/containers/json | inurl:2375/version | inurl:2376/version | intitle:Portainer | inurl:portainer', CAT, "site", ("docker", "admin"), "high")
D("Jenkins credentials and configuration", 'inurl:credentials.xml | inurl:config.xml inurl:jenkins | inurl:secret.key | inurl:master.key | intitle:"Dashboard [Jenkins]"', CAT, "site", ("ci", "admin", "secret"), "high")
D("GitLab CI variables and runner", 'inurl:.gitlab-ci.yml | inurl:config.toml inurl:gitlab-runner | inurl:.gitlab/ci | intext:"CI_JOB_TOKEN" | intext:"GITLAB_TOKEN"', CAT, "site", ("ci", "secret"), "medium")
D("GitHub Actions secrets and workflows", 'inurl:.github/workflows | inurl:.github/actions | intext:"secrets." intext:"GITHUB_TOKEN" | intext:"ACTIONS_RUNNER_DEBUG"', CAT, "site", ("ci", "github"), "low")
D("npm, PyPI and registry tokens", 'inurl:.npmrc | inurl:.pypirc | inurl:pip.conf | intext:"_authToken" | intext:"//registry.npmjs.org/:_authToken"', CAT, "site", ("secret", "creds", "ci"), "high")
D("Ansible and Terraform secret files", 'inurl:ansible.cfg | inurl:inventory.ini | inurl:vault.yml | inurl:.vault_pass | ext:tfvars | ext:tfstate', CAT, "site", ("ci", "secret", "cloud"), "high")
D("ArgoCD, Rancher, Vault and Consul", 'intitle:"Argo CD" | intitle:"Rancher" | intitle:"Vault" inurl:ui/vault | intitle:"Consul" inurl:ui/', CAT, "site", ("admin", "devops"), "medium")
D("CI/CD environment files", 'inurl:.env.ci | inurl:.env.staging | inurl:.env.production | inurl:.env.prod | inurl:.env.test', CAT, "site", ("ci", "config", "secret"), "high")
D("Terraform plan and output files", "ext:tfplan | inurl:terraform.tfstate.backup | inurl:plan.out | inurl:terraform-show.txt", CAT, "site", ("cloud", "secret"), "high")
D("Nexus, Artifactory and Harbor", 'intitle:"Nexus Repository Manager" | inurl:service/rest/v1/status | intitle:"JFrog" | intitle:"Harbor" inurl:harbor/projects', CAT, "site", ("devops", "admin"), "low")
D("Build and deployment logs", 'inurl:build.log | inurl:deploy.log | inurl:ci.log | inurl:pipeline.log | intext:"BUILD SUCCESSFUL" ext:log', CAT, "site", ("ci", "logs"), "medium")

# ---------------------------------------------------------------------------
# 19) Cloud & SaaS (AWS/Azure/GCP)
# ---------------------------------------------------------------------------
CAT = "Cloud & SaaS (AWS/Azure/GCP)"
D("AWS presigned URLs", 'intext:"X-Amz-Signature" | intext:"X-Amz-Credential" | intext:"X-Amz-Security-Token" | inurl:X-Amz-Algorithm', CAT, "site", ("cloud", "aws", "secret"), "high")
D("Azure SAS tokens", 'intext:"sv=" intext:"sig=" intext:"blob.core.windows.net" | intext:"SharedAccessSignature" | intext:"AccountKey="', CAT, "site", ("cloud", "azure", "secret"), "high")
D("GCP service account JSON", 'intext:"service_account" intext:"private_key_id" | intext:"client_email" intext:"project_id"', CAT, "site", ("cloud", "gcp", "secret"), "high", quick=True)
D("AWS credential and role files", 'inurl:.aws/credentials | inurl:.aws/config | intext:"AWS_SESSION_TOKEN" | intext:"AWS_SECRET_ACCESS_KEY"', CAT, "site", ("cloud", "aws", "creds"), "critical")
D("Azure and Microsoft 365 configuration", 'inurl:azuredeploy.parameters.json | intext:"AZURE_CLIENT_SECRET" | intext:"azure_storage_connectionstring" | intext:"DefaultEndpointsProtocol=https"', CAT, "site", ("cloud", "azure", "config"), "high")
D("GCP and Firebase project configuration", 'inurl:app.yaml | inurl:firebase.json | inurl:.firebaserc | intext:"firebaseio.com" | intext:"storage.googleapis.com"', CAT, "site", ("cloud", "gcp", "config"), "medium")
D("Cloudflare, R2 and MinIO keys", 'intext:"R2_ACCESS_KEY_ID" | intext:"MINIO_ROOT_PASSWORD" | intext:"CLOUDFLARE_API_TOKEN" | intext:"CF_ACCOUNT_ID"', CAT, "site", ("cloud", "secret"), "high")
D("SaaS API keys (Stripe, Twilio, SendGrid)", 'intext:"sk_live_" | intext:"rk_live_" | intext:"SG." intext:"sendgrid" | intext:"AC" intext:"twilio"', CAT, "site", ("secret", "saas", "api"), "critical")
D("Cloud storage share links", 'site:drive.google.com "{domain}" | site:docs.google.com "{domain}" | site:dropbox.com "{domain}" | site:onedrive.live.com "{domain}"', CAT, "global", ("cloud", "osint", "saas"), "medium")
D("Open cloud bucket listings (AWS)", 'intitle:"<ListBucketResult" | intext:"<ListBucketResult" intext:"s3.amazonaws.com" | inurl:s3.amazonaws.com intext:"<Contents>"', CAT, "global", ("cloud", "aws", "bucket"), "high")
D("Open cloud bucket listings (GCP/Azure)", 'intitle:"<ListBucketResult" intext:"storage.googleapis.com" | intext:"<EnumerationResults" intext:"blob.core.windows.net"', CAT, "global", ("cloud", "gcp", "azure", "bucket"), "medium")
D("SaaS tokens and webhook URLs", 'intext:"hooks.slack.com/services/" | intext:"discord.com/api/webhooks/" | intext:"xoxb-" | intext:"glpat-"', CAT, "site", ("secret", "saas"), "critical")
D("Vercel, Netlify and Heroku configuration", 'inurl:.vercel/project.json | inurl:netlify.toml | inurl:vercel.json | inurl:app.json inurl:heroku | intext:"VERCEL_TOKEN"', CAT, "site", ("cloud", "config"), "medium")

# ---------------------------------------------------------------------------
# 20) Mobile & API Surface
# ---------------------------------------------------------------------------
CAT = "Mobile & API Surface"
D("Google services files (mobile)", "inurl:google-services.json | inurl:GoogleService-Info.plist | intext:\"gcm_defaultSenderId\" | intext:\"GOOGLE_APP_ID\"", CAT, "site", ("mobile", "secret", "config"), "high", quick=True)
D("Mobile application packages", "ext:apk | ext:ipa | ext:aab | ext:xapk | ext:mobileprovision | ext:keystore", CAT, "site", ("mobile",), "medium")
D("Mobile build and configuration traces", 'inurl:AndroidManifest.xml | inurl:build.gradle | inurl:Info.plist | inurl:strings.xml inurl:values', CAT, "site", ("mobile", "source"), "low")
D("Universal links and app verification", 'inurl:.well-known/assetlinks.json | inurl:apple-app-site-association | intext:"applinks" intext:"apps"', CAT, "site", ("mobile", "config"), "low")
D("Postman and API collections", 'site:postman.com "{name}" | inurl:postman_collection.json | intext:"postman" intext:"collection" ext:json', CAT, "global", ("api", "osint"), "medium")
D("Swagger, OpenAPI and ReDoc", 'inurl:swagger.json | inurl:openapi.json | inurl:api-docs | inurl:swagger-ui.html | inurl:v3/api-docs | inurl:redoc', CAT, "site", ("api", "docs"), "medium")
D("gRPC and protobuf definitions", 'ext:proto | intext:"service" intext:"rpc" ext:proto | inurl:grpc.health.v1 | inurl:reflection', CAT, "site", ("api",), "low")
D("API key in URL parameters", 'inurl:?api_key= | inurl:?apikey= | inurl:?key= | inurl:&api_key= | inurl:?access_token=', CAT, "site", ("api", "secret"), "high")
D("Mobile API and staging environments", 'inurl:api.staging | inurl:api.dev | inurl:api.uat | inurl:mobile-api | inurl:/api/mobile/', CAT, "site", ("api", "mobile"), "medium")
D("GraphQL and WebSocket endpoints", 'inurl:/graphql | inurl:/graphiql | inurl:/subscriptions | inurl:wss:// | inurl:/socket.io/', CAT, "site", ("api",), "low")
D("API documentation and test panels", 'intitle:"Swagger UI" | intitle:"ReDoc" | intitle:"API Playground" | intitle:"API Explorer" | inurl:api-explorer', CAT, "site", ("api", "docs", "admin"), "medium")
D("Mobile app store and privacy traces", 'site:play.google.com "{name}" | site:apps.apple.com "{name}" | site:appfigures.com "{name}"', CAT, "global", ("mobile", "osint"), "low")

# ---------------------------------------------------------------------------
# 21) Turkish OSINT & Public Sector
# ---------------------------------------------------------------------------
CAT = "Turkish OSINT & Public Sector"
D("Turkish confidential documents", '"gizli" | "ozeldir" | "kurum icidir" | "yalnizca yetkililer" | "yetkisiz erisim" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)', CAT, "site", ("osint", "docs", "tr"), "high")
D("Turkish password and user data", '"sifre" | "kullanici adi" | "parola" ext:txt | ext:csv | ext:xls | ext:xlsx | ext:log', CAT, "site", ("creds", "tr"), "high")
D("Turkish identity and tax data", '"tc kimlik" | "t.c. kimlik" | "vergi numarasi" | "vergi no" ext:pdf | ext:xls | ext:xlsx | ext:csv | ext:docx', CAT, "site", ("pii", "osint", "tr"), "high")
D("Turkish employee and student lists", '"personel listesi" | "calisan listesi" | "ogrenci listesi" | "kadro listesi" ext:xls | ext:xlsx | ext:csv | ext:pdf', CAT, "site", ("pii", "osint", "tr"), "medium")
D("Turkish contracts, invoices and proposals", '("sozlesme" | "fatura" | "teklif" | "mutabakat" | "tutanak") (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', CAT, "site", ("docs", "osint", "tr"), "low")
D("Turkish phone and email lists", '("telefon listesi" | "eposta listesi" | "e-posta listesi" | "rehber") (ext:xls | ext:xlsx | ext:csv | ext:pdf)', CAT, "site", ("pii", "osint", "tr"), "medium")
D("Turkish public sector documents", 'site:gov.tr "{name}" | site:edu.tr "{name}" | "kamu" "ihale" "{name}" filetype:pdf', CAT, "global", ("osint", "tr", "public"), "low")
D("Turkish tenders and procurement", '"ihale ilani" | "satin alma" | "teknik sartname" | "idari sartname" "{name}" (filetype:pdf | filetype:doc | filetype:docx)', CAT, "global", ("osint", "tr"), "low")
D("Turkish forums and community content", 'site:eksisozluk.com "{name}" | site:forum.donanimhaber.com "{name}" | site:kizlarsoruyor.com "{name}" | site:technopat.net "{name}"', CAT, "global", ("osint", "social", "tr"), "low")
D("Turkish job postings and careers", 'site:kariyer.net "{name}" | site:secretcv.com "{name}" | site:isbul.net "{name}" | site:linkedin.com/jobs "{name}"', CAT, "global", ("osint", "tr"), "low")
D("Turkish news and press releases", '"{name}" ("basin aciklamasi" | "haber" | "duyuru" | "aciklama") (site:hurriyet.com.tr | site:milliyet.com.tr | site:ntv.com.tr | site:aa.com.tr | site:dha.com.tr)', CAT, "global", ("osint", "news", "tr"), "low")
D("Turkish file sharing and cloud", 'site:yadi.sk "{name}" | site:drive.google.com "{name}" | site:wetransfer.com "{name}" | site:dosya.co "{name}"', CAT, "global", ("osint", "cloud", "tr"), "low")

# ---------------------------------------------------------------------------
# 22) Supply Chain & Leaks
# ---------------------------------------------------------------------------
CAT = "Supply Chain & Leaks"
D("Hugging Face models and datasets", 'site:huggingface.co "{name}" | site:huggingface.co/datasets "{name}" | intext:"hf_" intext:"huggingface"', CAT, "global", ("osint", "ai", "source"), "low")
D("Kaggle and dataset shares", 'site:kaggle.com "{name}" | site:kaggle.com/datasets "{name}" | site:data.world "{name}"', CAT, "global", ("osint", "data"), "low")
D("npm, PyPI and package repository traces", 'site:npmjs.com "{name}" | site:pypi.org "{name}" | site:libraries.io "{name}" | site:npms.io "{name}"', CAT, "global", ("osint", "source", "supply"), "low")
D("Docker Hub and container images", 'site:hub.docker.com "{name}" | site:quay.io "{name}" | site:gcr.io "{name}"', CAT, "global", ("osint", "supply", "cloud"), "low")
D("Postman, SwaggerHub and API shares", 'site:postman.com "{name}" | site:swaggerhub.com "{name}" | site:rapidapi.com "{name}"', CAT, "global", ("osint", "api", "supply"), "low")
D("Replit, CodeSandbox and online IDE traces", 'site:replit.com "{name}" | site:codesandbox.io "{name}" | site:stackblitz.com "{name}" | site:gitpod.io "{name}"', CAT, "global", ("osint", "source"), "low")
D("Notion, Confluence and wiki leaks", 'site:notion.site "{name}" | site:*.atlassian.net "{name}" | site:confluence.com "{name}" | site:readthedocs.io "{name}"', CAT, "global", ("osint", "docs"), "medium")
D("Airtable, Trello and project boards", 'site:airtable.com "{name}" | site:trello.com "{name}" | site:miro.com "{name}" | site:figma.com "{name}"', CAT, "global", ("osint", "saas"), "medium")
D("Leaked data and breach mentions", '"{domain}" ("breach" | "leak" | "leaked" | "sizinti" | "dump" | "combolist" | "database dump")', CAT, "global", ("osint", "breach", "creds"), "medium")
D("Mobile app and API key leaks", '"{name}" ("google-services.json" | "GoogleService-Info.plist" | "api_key" | "apikey") -site:{domain}', CAT, "global", ("osint", "secret", "mobile"), "medium")
D("Code sharing and paste sites (broad)", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:rentry.co "{domain}" | site:controlc.com "{domain}" | site:justpaste.it "{domain}" | site:ideone.com "{domain}" | site:dpaste.org "{domain}"', CAT, "global", ("osint", "source", "paste"), "medium")
D("Social media and community traces", '("{name}" OR "{domain}") (site:reddit.com | site:news.ycombinator.com | site:quora.com | site:medium.com | site:dev.to | site:producthunt.com)', CAT, "global", ("osint", "social"), "low")
D("Vulnerability and CVE references", '"{name}" ("CVE-" | "vulnerability" | "zafiyet" | "exploit") (site:github.com | site:exploit-db.com | site:nvd.nist.gov)', CAT, "global", ("osint", "bugbounty", "vuln"), "low")

# ---------------------------------------------------------------------------
# 23) File & Metadata Leaks
# ---------------------------------------------------------------------------
CAT = "File & Metadata Leaks"
D("macOS .DS_Store files", "inurl:.DS_Store | ext:DS_Store", CAT, "site", ("meta", "listing"), "medium")
D("Windows Thumbs.db and desktop.ini", "inurl:Thumbs.db | inurl:desktop.ini | ext:db inurl:Thumbs", CAT, "site", ("meta",), "low")
D("IDE and editor configurations", "inurl:.idea/workspace.xml | inurl:.vscode/settings.json | inurl:.project | inurl:.classpath | inurl:.sublime-project", CAT, "site", ("config", "source"), "medium")
D("Package manager lock files", "inurl:composer.lock | inurl:package-lock.json | inurl:yarn.lock | inurl:pnpm-lock.yaml | inurl:poetry.lock | inurl:Pipfile.lock", CAT, "site", ("source", "info"), "low")
D("Git and version control artifacts", 'inurl:.gitignore | inurl:.gitattributes | inurl:.gitmodules | inurl:.git/logs/HEAD | inurl:.git/packed-refs', CAT, "site", ("git", "source"), "medium")
D("Backup and temporary extensions (broad)", "ext:swp | ext:swo | ext:tmp | ext:temp | ext:bak | ext:old | ext:orig | ext:save | ext:backup | ext:~", CAT, "site", ("backup",), "medium")
D("File and directory listing traces", 'intitle:"index of" inurl:uploads | intitle:"index of" inurl:files | intitle:"index of" inurl:download | intitle:"index of" inurl:assets', CAT, "inurl", ("listing",), "medium")
D("Source code and compiled files", "ext:jsp.bak | ext:php.bak | ext:asp.bak | ext:aspx.bak | ext:java | ext:class | ext:pyc", CAT, "site", ("source", "backup"), "low")
D("Compressed source and backup archives", 'ext:tar | ext:tar.gz | ext:tgz | ext:zip | ext:rar | ext:7z inurl:backup | inurl:src | inurl:source | inurl:release', CAT, "site", ("backup", "source"), "medium")
D("File metadata and configuration leftovers", "ext:lock | ext:sum | ext:mod | ext:log | ext:cache | ext:pid | ext:sock", CAT, "site", ("meta", "info"), "low")
D("Open directory listing (by extension)", 'intitle:"index of" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:zip | ext:sql | ext:log)', CAT, "site", ("listing", "docs"), "medium")
D("Hidden and dot files", 'inurl:".env" | inurl:".git" | inurl:".svn" | inurl:".hg" | inurl:".DS_Store" | inurl:".htpasswd" | inurl:".htaccess"', CAT, "site", ("config", "meta", "secret"), "high")

# Category -> profile hints (used to derive profiles)
CATEGORY_PROFILE_HINTS = {
    "Directory Listings": ("exposed", "bugbounty"),
    "Backups & Old Files": ("exposed", "bugbounty"),
    "Configuration & Secrets": ("exposed", "creds", "bugbounty"),
    "Credentials": ("creds", "exposed"),
    "Databases & Logs": ("exposed", "bugbounty"),
    "Documents": ("exposed", "osint"),
    "Login & Admin Panels": ("admin", "bugbounty"),
    "Web Server & Error Messages": ("bugbounty", "exposed"),
    "Devices & IoT": ("admin", "osint"),
    "Cloud & Storage": ("exposed", "osint", "bugbounty"),
    "DevOps & Infrastructure": ("admin", "bugbounty", "exposed", "devops"),
    "Source Code & Leaks": ("osint", "exposed"),
    "OSINT & Social": ("osint",),
    "Web Vulnerabilities & Bug Bounty": ("bugbounty",),
    "Network & Infrastructure Info": ("osint",),
    "Modern Web & JS Leaks": ("bugbounty", "exposed", "osint"),
    "Identity & Tokens (JWT/OAuth)": ("creds", "exposed", "bugbounty"),
    "Kubernetes, Docker & CI/CD": ("admin", "exposed", "bugbounty", "devops"),
    "Cloud & SaaS (AWS/Azure/GCP)": ("exposed", "creds", "osint"),
    "Mobile & API Surface": ("bugbounty", "exposed", "osint"),
    "Turkish OSINT & Public Sector": ("osint", "exposed"),
    "Supply Chain & Leaks": ("osint", "exposed"),
    "File & Metadata Leaks": ("exposed", "bugbounty"),
}


def build_builtin_dorks() -> list[Dork]:
    dorks: list[Dork] = []
    for idx, item in enumerate(RAW, start=1):
        profiles = list(item["profiles"])
        for hint in CATEGORY_PROFILE_HINTS.get(item["category"], ()):
            if hint not in profiles:
                profiles.append(hint)
        if "full" not in profiles:
            profiles.append("full")
        dorks.append(Dork(
            id=f"DH-{idx:03d}",
            title=item["title"],
            query=item["query"],
            category=item["category"],
            mode=item["mode"],
            tags=item["tags"],
            severity=item["severity"],
            profiles=profiles,
            source="builtin",
            description=item["description"],
        ))
    return dorks
