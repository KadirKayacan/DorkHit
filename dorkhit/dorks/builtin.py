"""DorkHit yerlesik dork katalogu.

Kategoriler GHDB mantigina benzer ama daha genis bir kapsama sahiptir:
dosya sizintilari, kimlik bilgileri, bulut depoları, DevOps panelleri,
bug bounty ve OSINT sorgulari. `mode` alani dork'un hedefe nasil
uyarlanacagini belirler: site -> site:hedef, inurl -> inurl:hedef, global -> oldugu gibi.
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
# 1) Dizin Listeleme
# ---------------------------------------------------------------------------
CAT = "Dizin Listeleme"
D("Dizin listeleme - parent directory", 'intitle:"index of" "parent directory"', CAT, "site", ("listing",), "medium", quick=True)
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
    D(f'Dizin listeleme - "{term}"', f'intitle:"index of" "{term}"', CAT, "site", ("listing", term.strip(".")), sev)
D("Dizin listeleme - Turkce sayfalar", 'intitle:"index of" "parent directory"', CAT, "global", ("listing",), "low",
  profiles=("osint",))
D("Dizin listeleme - kok dizin", 'intitle:"index of" intext:"parent directory" intext:"backup"', CAT, "site", ("listing",), "medium")

# ---------------------------------------------------------------------------
# 2) Yedek & Eski Dosyalar
# ---------------------------------------------------------------------------
CAT = "Yedek & Eski Dosyalar"
D("Yedek dosya uzantilari", "ext:bkf | ext:bkp | ext:bak | ext:old | ext:backup", CAT, "site", ("backup",), "high", quick=True)
D("Yedek ve arsiv uzantilari (genis)", "ext:bak | ext:backup | ext:old | ext:orig | ext:save | ext:swp | ext:swo | ext:tmp | ext:~", CAT, "site", ("backup",), "high")
D("Sikistirilmis arsivler", "ext:zip | ext:rar | ext:7z | ext:tar | ext:gz | ext:tgz | ext:bz2 | ext:xz", CAT, "site", ("backup", "archive"), "medium")
D("SQL yedekleri", "ext:sql | ext:sql.gz | ext:sql.zip | ext:dmp | ext:dump", CAT, "site", ("backup", "database"), "critical", quick=True)
D("Veritabani dosyalari", "ext:dbf | ext:mdb | ext:accdb | ext:sqlite | ext:sqlite3 | ext:db", CAT, "site", ("backup", "database"), "high")
D("Yedek adli dosyalar", 'inurl:backup | inurl:backups | inurl:bak | inurl:old | inurl:copy | inurl:dump', CAT, "inurl", ("backup",), "medium")
D("Otomatik yedek isimleri", 'inurl:".bak" | inurl:"_bak" | inurl:"-backup" | inurl:".old" | inurl:".orig"', CAT, "inurl", ("backup",), "medium")
D("Veritabani yedek isimleri", 'inurl:backup.sql | inurl:dump.sql | inurl:database.sql | inurl:db.sql | inurl:backup.zip', CAT, "inurl", ("backup", "database"), "critical")
D("WordPress yedek dosyalari", "ext:sql.gz | ext:sql.zip | inurl:wp-config.bak | inurl:wp-content/backup", CAT, "site", ("backup", "wordpress"), "high")
D("Eski site kopyalari", 'inurl:old | inurl:site_old | inurl:website_old | inurl:old_site | inurl:dev | inurl:staging', CAT, "inurl", ("backup", "staging"), "low")
D("Yedek klasoru listeleri", 'intitle:"index of" inurl:/backup/ | intitle:"index of" inurl:/backups/', CAT, "inurl", ("backup", "listing"), "high")
D("Sikistirilmis kaynak kod", "ext:zip | ext:tar.gz | ext:rar", CAT, "site", ("backup", "source"), "low")
D("Editor gecici dosyalari", "ext:swp | ext:swo | ext:tmp | ext:bak | ext:orig", CAT, "site", ("backup",), "medium")
D("Config yedekleri", "inurl:config.bak | inurl:web.config.bak | inurl:.env.bak | inurl:settings.py.bak", CAT, "inurl", ("backup", "config"), "high")
D("Log yedekleri", "ext:log.1 | ext:log.old | ext:log.gz | inurl:access.log. | inurl:error.log.", CAT, "site", ("backup", "logs"), "medium")
add = D  # kisaltma

# ---------------------------------------------------------------------------
# 3) Yapilandirma & Sirlar
# ---------------------------------------------------------------------------
CAT = "Yapilandirma & Sirlar"
D("Ortam degiskeni dosyalari (.env)", "ext:env | ext:env.local | inurl:.env | inurl:.env.production | inurl:.env.backup", CAT, "site", ("config", "secret", "env"), "critical", quick=True)
D("Genel yapilandirma dosyalari", "ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg | ext:txt | ext:ora | ext:ini", CAT, "site", ("config",), "medium", quick=True)
D("YAML/TOML yapilandirmalari", "ext:yml | ext:yaml | ext:toml | ext:properties | ext:prop", CAT, "site", ("config",), "medium")
D("JSON yapilandirma ve anahtar dosyalari", "ext:json inurl:config | ext:json inurl:credentials | ext:json inurl:service-account | ext:json inurl:firebase", CAT, "site", ("config", "secret"), "high")
D(".git klasoru ve config", 'inurl:"/.git" | inurl:".git/config" | inurl:".git/HEAD"', CAT, "inurl", ("config", "git", "secret"), "critical", quick=True)
D(".git indeks sizintisi", 'inurl:"/.git/index" | inurl:"/.git/logs" | inurl:"/.git/refs"', CAT, "inurl", ("config", "git"), "high")
D("SVN ve mercurial klasorleri", 'inurl:"/.svn" | inurl:".svn/entries" | inurl:"/.hg"', CAT, "inurl", ("config", "source"), "high")
D(".htaccess ve .htpasswd", 'inurl:".htaccess" | inurl:".htpasswd" | inurl:".htpasswd.bak"', CAT, "inurl", ("config", "secret"), "high")
D("Web sunucu yapilandirmalari", "filetype:conf inurl:nginx | filetype:conf inurl:apache | filetype:conf inurl:httpd | filetype:config apache", CAT, "site", ("config",), "medium")
D("SSH ozel anahtarlari", 'ext:pem | ext:key | inurl:id_rsa | inurl:id_dsa | inurl:id_ed25519 | inurl:authorized_keys', CAT, "site", ("secret", "ssh"), "critical")
D("SSH anahtar basliklari", '"BEGIN RSA PRIVATE KEY" | "BEGIN OPENSSH PRIVATE KEY" | "BEGIN PRIVATE KEY" | "BEGIN DSA PRIVATE KEY"', CAT, "global", ("secret", "ssh"), "critical", profiles=("creds",))
D("AWS kimlik bilgileri", '"AWS_ACCESS_KEY_ID" | "aws_secret_access_key" | "AKIA" intext:secret', CAT, "global", ("secret", "cloud", "aws"), "critical", profiles=("creds",))
D("AWS yapilandirma dosyalari", 'inurl:.aws/credentials | inurl:credentials intext:aws_access_key_id | ext:ini intext:aws_secret_access_key', CAT, "global", ("secret", "cloud", "aws"), "critical")
D("Google servis hesabi anahtarlari", '"type": "service_account" "private_key" filetype:json', CAT, "global", ("secret", "cloud", "gcp"), "critical", profiles=("creds",))
D("Firebase ve Google API anahtarlari", '"AIza" "firebase" | intext:"api_key" intext:"AIza"', CAT, "global", ("secret", "api", "google"), "high")
D("Slack ve webhook tokenlari", '"xoxb-" | "xoxp-" | "hooks.slack.com/services/"', CAT, "global", ("secret", "token"), "critical", profiles=("creds",))
D("GitHub tokenlari ve anahtarlari", '"ghp_" | "github_pat_" | "gho_"', CAT, "global", ("secret", "token", "github"), "critical", profiles=("creds",))
D("Stripe ve odeme anahtarlari", '"sk_live_" | "rk_live_" | "pk_live_"', CAT, "global", ("secret", "payment"), "critical", profiles=("creds",))
D("Twilio, SendGrid ve Mailgun anahtarlari", '"SG." intext:"sendgrid" | "AC" intext:"twilio" | "key-" intext:"mailgun"', CAT, "global", ("secret", "api"), "high")
D("WP-Cron ve WordPress yapilandirma", 'inurl:wp-config.php | inurl:wp-config.bak | inurl:wp-config.txt | inurl:wp-config.php~', CAT, "inurl", ("config", "wordpress", "secret"), "high", quick=True)
D("Konteyner ve orkestrasyon sir dosyalari", 'inurl:.docker/config.json | inurl:docker-compose.yml | inurl:docker-compose.yaml | inurl:kubeconfig | inurl:.kube/config', CAT, "site", ("config", "docker", "secret"), "high")
D("PHP bilgi ve ayar dosyalari", 'inurl:php.ini | inurl:phpinfo.php | ext:ini intext:display_errors', CAT, "site", ("config", "php"), "medium")
D("Olasi parola ve sir dosyalari", 'inurl:passwd.txt | inurl:password.txt | inurl:secrets.txt | inurl:credentials.txt | inurl:secret.txt | inurl:htpasswd', CAT, "inurl", ("secret", "creds"), "high")
D("Apache/nginx kullanici dosyalari", 'inurl:.htpasswd | inurl:.htaccess | inurl:auth.conf | inurl:basic_auth', CAT, "site", ("config", "secret"), "medium")
D("Terraform ve altyapi durum dosyalari", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars | inurl:cloudformation.yaml', CAT, "site", ("config", "cloud", "secret"), "high")
D("CI/CD degisken dosyalari", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:.travis.yml | inurl:.circleci/config.yml | inurl:.github/workflows', CAT, "site", ("config", "devops"), "medium")
D("Uygulama ayar dosyalari", 'inurl:settings.py | inurl:settings.json | inurl:application.properties | inurl:application.yml | inurl:appsettings.json | inurl:web.config', CAT, "site", ("config",), "medium")

# ---------------------------------------------------------------------------
# 4) Kimlik Bilgileri
# ---------------------------------------------------------------------------
CAT = "Kimlik Bilgileri"
D("Parola iceren dosyalar", 'intext:"password" (ext:txt | ext:log | ext:csv | ext:xls | ext:xlsx | ext:doc | ext:docx | ext:pdf)', CAT, "site", ("creds", "secret"), "critical", quick=True)
D("Parola/anahtar iceren metin dosyalari", 'intext:"password =" | intext:"password:" | intext:"passwd:" | intext:"pwd=" ext:log | ext:txt | ext:ini | ext:conf', CAT, "site", ("creds",), "high")
D("Kullanici adi listeleri", 'ext:txt inurl:users | ext:csv inurl:users | ext:txt inurl:usernames | ext:txt inurl:emails', CAT, "site", ("creds", "osint"), "high")
D("Parola listeleri", 'ext:txt inurl:passwords | ext:txt inurl:passlist | ext:txt inurl:wordlist | ext:txt inurl:rockyou', CAT, "site", ("creds",), "high")
D("Kisisel veri dosyalari", 'ext:csv | ext:xls | ext:xlsx intext:"email" intext:"phone" | intext:"password" intext:"username"', CAT, "site", ("creds", "pii"), "high")
D("CSV veri tabani sizintilari", 'ext:csv ("email" | "password" | "username" | "telefon" | "sifre")', CAT, "site", ("creds", "pii"), "high")
D("Musteri ve calisan listeleri", 'ext:xls | ext:xlsx | ext:csv ("musteri" | "calisan" | "personel" | "customer" | "employee" | "client")', CAT, "site", ("pii", "creds"), "medium")
D("Sifre sifirla ve token URLleri", 'inurl:reset-password | inurl:password-reset | inurl:set-password | inurl:token= | inurl:activation', CAT, "inurl", ("creds", "auth"), "medium")
D("JWT ve bearer tokenlar", 'intext:"eyJ" intext:"Bearer" | intext:"Authorization: Bearer" | intext:"jsonwebtoken"', CAT, "site", ("creds", "token"), "high")
D("API anahtari iceren dosyalar", 'intext:"api_key" | intext:"apikey" | intext:"api_secret" | intext:"access_token" (ext:env | ext:js | ext:json | ext:yml | ext:txt | ext:conf)', CAT, "site", ("creds", "api"), "high")
D("Veritabani baglanti dizeleri", 'intext:"jdbc:" | intext:"mongodb://" | intext:"mysql://" | intext:"postgres://" | intext:"redis://" | intext:"Data Source="', CAT, "site", ("creds", "database"), "high")
D("Parola hash dosyalari", 'inurl:passwd | inurl:shadow | intext:"$2y$" | intext:"$1$" ext:txt', CAT, "site", ("creds",), "high")
D("Sohbet ve yapay zeka API anahtarlari", '"sk-" intext:"openai" | "sk-ant-" | "hf_" intext:"huggingface"', CAT, "global", ("creds", "api"), "high", profiles=("creds",))
D("Ozel anahtar ve sertifika dosyalari", 'ext:p12 | ext:pfx | ext:jks | ext:keystore | ext:pem intext:"PRIVATE KEY"', CAT, "site", ("creds", "secret"), "high")
D("Config dosyalarinda sifre", 'inurl:config intext:password | inurl:config intext:passwd | inurl:settings intext:password', CAT, "site", ("creds", "config"), "high")
D("FTP kimlik bilgileri", 'intext:"ftp://" intext:"@" | intext:"ftp_user" | intext:"ftp_password"', CAT, "site", ("creds",), "high")

# ---------------------------------------------------------------------------
# 5) Veritabani & Loglar
# ---------------------------------------------------------------------------
CAT = "Veritabani & Loglar"
D("Log dosyalari", "ext:log", CAT, "site", ("logs",), "medium", quick=True)
D("Erisim ve hata loglari", 'inurl:access.log | inurl:error.log | inurl:debug.log | inurl:app.log | inurl:server.log', CAT, "inurl", ("logs",), "high")
D("Log dosyasi icerikleri", '"PHP Warning" | "PHP Fatal error" | "Stack trace" | "Traceback (most recent call last)" ext:log', CAT, "site", ("logs", "errors"), "medium")
D("SQL hata mesajlari", 'intext:"sql syntax near" | intext:"syntax error has occurred" | intext:"incorrect syntax near" | intext:"unexpected end of SQL command" | intext:"Warning: mysql_connect()" | intext:"Warning: mysql_query()" | intext:"Warning: pg_connect()"', CAT, "site", ("errors", "sqli"), "high", quick=True)
D("MySQL hata mesajlari", 'intext:"You have an error in your SQL syntax" | intext:"mysql_fetch_array()" | intext:"mysql_num_rows()" | intext:"supplied argument is not a valid MySQL"', CAT, "site", ("errors", "sqli"), "medium")
D("PostgreSQL ve MSSQL hatalari", 'intext:"PostgreSQL query failed" | intext:"pg_query()" | intext:"Microsoft OLE DB Provider for SQL Server" | intext:"Unclosed quotation mark after the character string"', CAT, "site", ("errors", "sqli"), "medium")
D("Oracle hata mesajlari", 'intext:"ORA-00933" | intext:"ORA-01756" | intext:"ORA-00921" | intext:"ORA-06512"', CAT, "site", ("errors", "sqli"), "medium")
D("phpMyAdmin kurulumlari", 'inurl:phpmyadmin | intitle:phpMyAdmin | inurl:pma | inurl:mysqladmin', CAT, "inurl", ("database", "admin"), "medium")
D("Adminer ve yonetim arayuzleri", 'inurl:adminer.php | intitle:Adminer | inurl:adminer | intitle:"phpPgAdmin" | intitle:"phpMyAdmin"', CAT, "inurl", ("database", "admin"), "medium")
D("Phpinfo ve ortam bilgisi", 'ext:php intitle:phpinfo "published by the PHP Group"', CAT, "site", ("info", "php"), "medium", quick=True)
D("Dosya yukleme klasorleri", 'intitle:"index of" inurl:upload | intitle:"index of" inurl:uploads | intitle:"index of" inurl:files', CAT, "inurl", ("listing",), "medium")
D("Web sunucu durum sayfalari", 'intitle:"Apache Status" | intitle:"Apache2 Ubuntu Default Page" | intitle:"Welcome to nginx" | intitle:"IIS Windows Server"', CAT, "site", ("info", "server"), "low")
D("Sunucu durum ve istatistik", 'inurl:server-status | inurl:server-info | intitle:"Apache Server Status" | inurl:nginx_status', CAT, "site", ("info", "server"), "medium")
D("Veritabani yonetim panelleri", 'intitle:"phpMyAdmin" inurl:index.php | intitle:"Mongo Express" | intitle:"CouchDB" | intitle:"Elasticsearch"', CAT, "global", ("database", "admin"), "medium", profiles=("admin",))
D("Elasticsearch ve Kibana", 'intitle:"Kibana" inurl:app/kibana | intitle:"elastic" inurl:_cat/indices | inurl:9200/_cat', CAT, "site", ("database", "devops"), "medium")
D("Hata ayiklama ve stack trace", 'intext:"Fatal error" | intext:"Uncaught exception" | intext:"Whoops, looks like something went wrong" | intitle:"500 Internal Server Error"', CAT, "site", ("errors",), "low")

# ---------------------------------------------------------------------------
# 6) Dokumanlar
# ---------------------------------------------------------------------------
CAT = "Dokumanlar"
D("Ofis ve belge dosyalari", "ext:doc | ext:docx | ext:xls | ext:xlsx | ext:ppt | ext:pptx | ext:pdf | ext:odt | ext:rtf | ext:csv", CAT, "site", ("docs",), "medium")
D("PDF belgeleri", "filetype:pdf", CAT, "site", ("docs",), "low")
D("Gizli/ozel ibareli belgeler", '"not for distribution" | "confidential" | "employee only" | "proprietary" | "top secret" | "classified" | "trade secret" | "internal use only" | "gizli" | "ozeldir"', CAT, "site", ("docs", "secret"), "high", quick=True)
D("Gizli belge + uzanti", '"confidential" | "gizli" | "internal use only" | "not for distribution" (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', CAT, "site", ("docs", "secret"), "high")
D("Fatura, sozlesme ve teklifler", '("fatura" | "sozlesme" | "teklif" | "invoice" | "contract" | "proposal") (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)', CAT, "site", ("docs", "osint"), "low")
D("CV ve is basvurulari", '("ozgecmis" | "resume" | "curriculum vitae" | "CV") (ext:pdf | ext:doc | ext:docx)', CAT, "site", ("docs", "osint"), "low")
D("E-posta ve telefon iceren belgeler", '("email" | "e-posta" | "telefon" | "phone" | "mobile") (ext:csv | ext:xls | ext:xlsx)', CAT, "site", ("docs", "pii"), "medium")
D("Teknik semalar ve cizimler", 'ext:dwg | ext:dxf | ext:step | ext:stp | ext:iges', CAT, "site", ("docs",), "low")
D("Sunum dosyalari", "filetype:pptx | filetype:ppt | filetype:odp", CAT, "site", ("docs",), "low")
D("Taranmis belgeler", 'inurl:scan | inurl:belge | inurl:document | inurl:arsiv', CAT, "inurl", ("docs", "osint"), "low")
D("Yedeklenmis dokumanlar", "ext:pdf.bak | ext:doc.bak | ext:xls.bak | ext:pdf~ | ext:doc~", CAT, "site", ("docs", "backup"), "medium")

# ---------------------------------------------------------------------------
# 7) Giris & Yonetim Panelleri
# ---------------------------------------------------------------------------
CAT = "Giris & Yonetim Panelleri"
D("Giris sayfalari", 'inurl:login | inurl:signin | intitle:Login | intitle:"Sign in" | inurl:auth', CAT, "site", ("admin", "login"), "medium")
D("Yonetici girisleri", 'inurl:admin | inurl:adminlogin | inurl:administrator | intitle:Admin | inurl:admin.php', CAT, "site", ("admin", "login"), "medium")
D("Yonetim panelleri", 'intitle:admin | intitle:"Admin Panel" | intitle:"Control Panel" | intitle:"Yonetim Paneli" | intitle:"Dashboard" inurl:admin', CAT, "site", ("admin",), "high", quick=True)
D("Kullanici portallari", 'inurl:portal | inurl:userportal | inurl:memberlogin | inurl:loginpanel | inurl:cpanel | inurl:webmail', CAT, "site", ("admin", "login"), "low")
D("Sifremi unuttum sayfalari", 'inurl:forgot | inurl:forgot-password | inurl:password-reset | intitle:"Forgot Password" | intitle:"Sifremi Unuttum"', CAT, "site", ("auth", "login"), "low")
D("Kayit sayfalari", 'inurl:signup | inurl:register | intitle:Signup | intitle:"Register" | inurl:kayit', CAT, "site", ("auth",), "low")
D("WordPress giris ve yonetim", 'inurl:wp-admin | inurl:wp-login.php | intitle:"WordPress" inurl:login', CAT, "site", ("admin", "wordpress"), "medium", quick=True)
D("phpMyAdmin girisleri", 'intitle:phpMyAdmin | intitle:"phpMyAdmin" inurl:index.php | inurl:phpmyadmin/index.php', CAT, "global", ("admin", "database"), "medium", profiles=("admin",))
D("Jira, Confluence ve Atlassian", 'site:atlassian.net | inurl:jira/login | inurl:confluence/login | intitle:"Jira" | intitle:"Confluence"', CAT, "global", ("admin", "devops", "saas"), "low", profiles=("admin",))
D("Jenkins, GitLab ve CI panelleri", 'intitle:"Dashboard [Jenkins]" | intitle:"GitLab" | intitle:"GitLab Community Edition" | inurl:/users/sign_in', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Grafana, Prometheus ve izleme", 'intitle:"Grafana" | intitle:"Prometheus Time Series Collection and Processing Server" | inurl:/graph/d/ | inurl:9090/graph', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Kibana ve elastik paneller", 'intitle:"Kibana" | intitle:"Elastic" inurl:app/kibana | inurl:5601/app/kibana', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Docker, Portainer ve Kubernetes panelleri", 'intitle:Portainer | intitle:"Kubernetes Dashboard" | inurl:8443/#!/login | intitle:"Rancher"', CAT, "global", ("admin", "devops", "cloud"), "medium", profiles=("admin",))
D("Router ve cihaz arayuzleri", 'intitle:"RouterOS" | intitle:"MikroTik" | intitle:"OpenWrt" | intitle:"pfSense" | intitle:"FortiGate" | intitle:"Sophos"', CAT, "global", ("admin", "iot", "network"), "medium", profiles=("admin",))
D("Kamera ve NVR arayuzleri", 'intitle:"Network Camera" | intitle:"Hikvision" | intitle:"Dahua" | intitle:"Live View" | inurl:view/index.shtml', CAT, "global", ("admin", "iot", "camera"), "high", profiles=("admin",))
D("Yazici ve tarayici arayuzleri", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"Printer" inurl:hp/device | inurl:ipp', CAT, "global", ("admin", "iot"), "low", profiles=("admin",))
D("Tomcat ve uygulama sunucusu yoneticisi", 'intitle:"Tomcat Manager" | inurl:/manager/html | intitle:"JBoss" | inurl:jmx-console | intitle:"WebLogic"', CAT, "global", ("admin", "server"), "high", profiles=("admin",))
D("Spring Boot actuator", 'inurl:/actuator | inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/mappings', CAT, "site", ("admin", "api", "devops"), "high")
D("Swagger ve API dokumantasyonu", 'intitle:"Swagger UI" | inurl:swagger-ui.html | inurl:/swagger/index.html | inurl:/api-docs | inurl:/v2/api-docs | inurl:/openapi.json', CAT, "site", ("admin", "api"), "medium", quick=True)
D("GraphQL arayuzleri", 'inurl:graphql | inurl:graphiql | inurl:playground | intitle:"GraphiQL"', CAT, "site", ("api",), "medium")
D("Redmine, Trac ve proje panelleri", 'intitle:"Redmine" | intitle:"Trac" | inurl:/projects | intitle:"MantisBT"', CAT, "global", ("admin", "devops"), "low", profiles=("admin",))
D("Webmail ve posta arayuzleri", 'intitle:"Roundcube Webmail" | intitle:"Webmail" | inurl:roundcube | inurl:squirrelmail | intitle:"Zimbra"', CAT, "global", ("admin", "mail"), "low", profiles=("admin",))
D("VPN ve uzak erisim panelleri", 'intitle:"GlobalProtect" | intitle:"Fortinet" | intitle:"SSL VPN" | inurl:/remote/login | inurl:/dana-na/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("Citrix ve uzak masaustu", 'intitle:"Citrix" | inurl:/Citrix/StoreWeb | intitle:"Remote Desktop Web Access" | inurl:/RDWeb/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("NVR ve DVR girisleri", 'intitle:"DVR" inurl:login | intitle:"NVR" inurl:login | inurl:/login.asp | intitle:"Web Viewer"', CAT, "global", ("admin", "iot", "camera"), "medium", profiles=("admin",))

# ---------------------------------------------------------------------------
# 8) Web Sunucu & Hata Mesajlari / Bilgi
# ---------------------------------------------------------------------------
CAT = "Web Sunucu & Hata Mesajlari"
D("Apache sunucu bilgisi", 'intitle:"Apache2 Debian Default Page" | intitle:"Apache HTTP Server Test Page" | "Apache Server at"', CAT, "site", ("server", "info"), "low")
D("IIS ve Windows sunucu bilgisi", 'intitle:"IIS Windows Server" | intitle:"Internet Information Services" | inurl:iisstart.htm', CAT, "site", ("server", "info"), "low")
D("Nginx varsayilan sayfasi", 'intitle:"Welcome to nginx!" | intitle:"Welcome to OpenResty!"', CAT, "global", ("server", "info"), "low")
D("PHP hata mesajlari", 'intext:"PHP Parse error" | intext:"PHP Warning" | intext:"PHP Fatal error" | intext:"on line" ext:php', CAT, "site", ("errors", "php"), "medium")
D("ASP.NET hata ve izleme", 'intext:"Server Error in" "Application" | intext:"ASP.NET_SessionId" | intext:"__VIEWSTATE" | intext:"YSOD"', CAT, "site", ("errors", "aspnet"), "medium")
D("Django ve Python hatalari", 'intext:"DisallowedHost at" | intext:"Traceback (most recent call last)" intext:"django" | intext:"DEBUG = True"', CAT, "site", ("errors", "python"), "high")
D("Ruby on Rails hatalari", 'intext:"Rails.root:" | intext:"ActionController::RoutingError" | intext:"ActiveRecord::RecordNotFound"', CAT, "site", ("errors", "rails"), "medium")
D("Java hata ve stack trace", 'intext:"java.lang.NullPointerException" | intext:"org.springframework" intext:"Exception" | intext:"HTTP Status 500"', CAT, "site", ("errors", "java"), "low")
D("Dosya yolu ifsasi (path disclosure)", 'intext:"Warning: include(" | intext:"Warning: require(" | intext:"Fatal error: require_once()" | intext:"failed to open stream:"', CAT, "site", ("errors", "lfi"), "medium")
D("Ortam ve hata ayiklama modu", 'intext:"DEBUG=True" | intext:"APP_DEBUG=true" | intitle:"Whoops!" | intext:"An application error occurred on the server"', CAT, "site", ("errors", "config"), "high")

# ---------------------------------------------------------------------------
# 9) Cihazlar & IoT
# ---------------------------------------------------------------------------
CAT = "Cihazlar & IoT"
D("Ag ve router arayuzleri", 'intitle:"RouterOS" | intitle:"MikroTik RouterOS" | intitle:"pfSense" | intitle:"OpenWrt" | intitle:"DD-WRT" | intitle:"NETGEAR"', CAT, "global", ("iot", "network"), "medium")
D("IP kameralar", 'intitle:"Network Camera" | inurl:/view/view.shtml | inurl:/cgi-bin/mjpg | intitle:"IP Camera" | intitle:"Axis"', CAT, "global", ("iot", "camera"), "high")
D("Hikvision ve Dahua", 'intitle:"Hikvision" | intitle:"Dahua" | inurl:/doc/page/login.asp | inurl:/RPC2_Login', CAT, "global", ("iot", "camera"), "high")
D("Yazicilar", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"CUPS" | inurl:/printers | intitle:"Lexmark"', CAT, "global", ("iot", "printer"), "low")
D("Endustriyel kontrol sistemleri", 'intitle:"SCADA" | intitle:"PLC" | intitle:"Siemens" inurl:portal | intitle:"WAGO" | intitle:"Modbus"', CAT, "global", ("iot", "ics"), "high", profiles=("osint", "admin"))
D("NAS ve depolama cihazlari", 'intitle:"Synology DiskStation" | intitle:"QNAP" | intitle:"WD My Cloud" | intitle:"TrueNAS" | intitle:"FreeNAS"', CAT, "global", ("iot", "storage"), "medium")
D("Yazici ve tarayici web arayuzu", 'intitle:"HP" inurl:hp/device | inurl:/ipp/print | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("Yazici ve tarayici arayuzleri (marka)", 'intitle:"HP LaserJet" | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("UPS ve guc cihazlari", 'intitle:"APC" inurl:login | intitle:"Eaton" | intitle:"UPS" inurl:status | intitle:"Tripp Lite"', CAT, "global", ("iot",), "medium")
D("VoIP ve telefon sistemleri", 'intitle:"Grandstream" | intitle:"Yealink" | intitle:"FreePBX" | intitle:"Asterisk" inurl:admin | intitle:"3CX"', CAT, "global", ("iot", "voip"), "medium")

# ---------------------------------------------------------------------------
# 10) Bulut & Depolama
# ---------------------------------------------------------------------------
CAT = "Bulut & Depolama"
D("Amazon S3 bucketlari (hedef adiyla)", 'site:s3.amazonaws.com "{name}" | site:*.s3.amazonaws.com "{domain}" | site:s3.amazonaws.com "{domain}"', CAT, "global", ("cloud", "aws", "bucket"), "high", quick=True)
D("Amazon S3 acik bucket listeleme", 'intitle:"index of" "s3.amazonaws.com" | inurl:s3.amazonaws.com inurl:index', CAT, "global", ("cloud", "aws", "listing"), "medium", profiles=("exposed",))
D("Google Cloud Storage bucketlari", 'site:storage.googleapis.com "{name}" | site:storage.googleapis.com "{domain}"', CAT, "global", ("cloud", "gcp", "bucket"), "high")
D("Google Cloud Storage listeleme", 'intitle:"index of" "storage.googleapis.com" | inurl:storage.googleapis.com inurl:xml', CAT, "global", ("cloud", "gcp", "listing"), "medium", profiles=("exposed",))
D("Azure Blob Storage", 'site:blob.core.windows.net "{name}" | site:blob.core.windows.net "{domain}"', CAT, "global", ("cloud", "azure", "bucket"), "high")
D("DigitalOcean Spaces", 'site:digitaloceanspaces.com "{domain}" | site:digitaloceanspaces.com "{name}"', CAT, "global", ("cloud", "bucket"), "medium")
D("Firebase ve veritabanlari", 'site:firebaseio.com "{name}" | inurl:firebaseio.com | intitle:"Firebase" inurl:database', CAT, "global", ("cloud", "firebase"), "medium")
D("Cloudfront ve CDN dagitimlari", 'site:cloudfront.net "{name}" | site:cloudfront.net "{domain}"', CAT, "global", ("cloud", "cdn"), "low")
D("Bulut depolama dosyalari", 'inurl:dropbox.com/s | inurl:drive.google.com/file | inurl:onedrive.live.com | inurl:docs.google.com/document', CAT, "global", ("cloud", "osint"), "low", profiles=("osint",))
D("Google Drive ve Docs paylasimlari", 'site:docs.google.com "{domain}" | site:drive.google.com "{domain}"', CAT, "global", ("cloud", "osint"), "medium", profiles=("osint",))
D("Bulut yapilandirma ve durum dosyalari", 'inurl:.s3.amazonaws.com intext:list-type=2 | inurl:blob.core.windows.net intext:comp=list', CAT, "global", ("cloud", "bucket"), "medium", profiles=("exposed",))
D("Acik bucket indeksleri", 'intitle:"index of" inurl:s3 | intitle:"index of" inurl:storage.googleapis.com | intitle:"index of" inurl:blob.core.windows.net', CAT, "global", ("cloud", "listing"), "medium", profiles=("exposed",))

# ---------------------------------------------------------------------------
# 11) DevOps & Altyapi
# ---------------------------------------------------------------------------
CAT = "DevOps & Altyapi"
D("Jenkins panelleri ve isler", 'intitle:"Dashboard [Jenkins]" | inurl:jenkins | inurl:/job/ | intitle:"Jenkins"', CAT, "site", ("devops", "admin"), "medium")
D("Grafana panelleri", 'intitle:"Grafana" | inurl:/d/ | inurl:/graph/ | inurl:login intext:Grafana', CAT, "site", ("devops", "admin"), "medium")
D("Kibana ve Elasticsearch", 'intitle:"Kibana" | inurl:app/kibana | inurl:_plugin/kibana | inurl:9200/_cat/indices', CAT, "site", ("devops", "database"), "medium")
D("Prometheus ve metrikler", 'intitle:"Prometheus Time Series Collection and Processing Server" | inurl:9090/graph | inurl:9090/targets | intext:"Prometheus" inurl:metrics', CAT, "site", ("devops",), "medium")
D("Docker ve Portainer", 'intitle:Portainer | inurl:portainer | intitle:"Docker" inurl:containers | inurl:2375/version | inurl:2375/containers/json', CAT, "site", ("devops", "docker"), "medium")
D("Kubernetes panelleri ve API", 'intitle:"Kubernetes Dashboard" | inurl:api/v1/namespaces | inurl:kubernetes | intext:"kubeconfig"', CAT, "site", ("devops", "k8s"), "medium")
D("Swagger, OpenAPI ve API dokumanlari", 'inurl:swagger | inurl:swagger-ui | inurl:api-docs | inurl:openapi.json | inurl:swagger.json | inurl:redoc', CAT, "site", ("api", "devops"), "medium")
D("GraphQL uclari", 'inurl:graphql | inurl:graphiql | inurl:__graphql | inurl:altair', CAT, "site", ("api",), "medium")
D("Traefik dashboard", 'intitle:traefik inurl:8080/dashboard | intitle:"Traefik" inurl:dashboard', CAT, "site", ("devops",), "low")
D("SonarQube, Nexus ve Artifactory", 'intitle:"SonarQube" | intitle:"Nexus Repository Manager" | intitle:"JFrog" | inurl:/artifactory/', CAT, "global", ("devops", "admin"), "low", profiles=("devops",))
D("RabbitMQ, Redis ve MQ panelleri", 'intitle:"RabbitMQ Management" | intitle:"Redis" inurl:redis | intitle:"Kafka" inurl:kafka | inurl:15672/', CAT, "global", ("devops", "database"), "medium", profiles=("admin",))
D("Spring Boot actuator uclari", 'inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/health | inurl:/actuator/mappings | inurl:/jolokia/', CAT, "site", ("devops", "api", "java"), "high")
D("CI/CD ve pipeline dosyalari", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:docker-compose.yml | inurl:docker-compose.yaml', CAT, "site", ("devops", "config"), "low")
D("Kubernetes ve Docker sir dosyalari", 'inurl:.docker/config.json | inurl:.kube/config | inurl:kubeconfig | inurl:docker.sock', CAT, "site", ("devops", "secret"), "high")
D("Terraform durum dosyalari", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars', CAT, "site", ("devops", "cloud", "secret"), "high")
D("Jupyter notebook sunuculari", 'intitle:"Jupyter Notebook" | inurl:/tree? | intitle:"Jupyter" inurl:login | inurl:8888/tree', CAT, "global", ("devops", "admin"), "medium", profiles=("admin",))
D("Kod kalite ve repo panelleri", 'intitle:"Gitea" | intitle:"Gogs" | intitle:"Bitbucket" | intitle:"Phabricator" | intitle:"Gerrit"', CAT, "global", ("devops", "admin"), "low", profiles=("admin",))
D("Mesaj kuyrugu ve cache panelleri", 'intitle:"Celery" | intitle:"Flower" | inurl:flower | intitle:"Memcached" | intitle:"CouchDB"', CAT, "global", ("devops",), "low", profiles=("admin",))

# ---------------------------------------------------------------------------
# 12) Kaynak Kod & Sizinti
# ---------------------------------------------------------------------------
CAT = "Kaynak Kod & Sizinti"
D("GitHub'da hedefe ait kod", 'site:github.com "{domain}" | site:github.com "{name}"', CAT, "global", ("source", "github", "osint"), "medium", quick=True)
D("GitLab ve Bitbucket kodlari", 'site:gitlab.com "{domain}" | site:bitbucket.org "{domain}" | site:github.com "{domain}" password', CAT, "global", ("source", "osint"), "medium")
D("Paste sitelerinde hedef", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:justpaste.it "{domain}" | site:rentry.co "{domain}" | site:controlc.com "{domain}"', CAT, "global", ("source", "osint", "paste"), "medium")
D("Kod paylasim sitelerinde hedef", 'site:ideone.com "{domain}" | site:codepen.io "{domain}" | site:jsfiddle.net "{domain}" | site:replit.com "{domain}" | site:gist.github.com "{domain}"', CAT, "global", ("source", "osint"), "medium")
D("StackOverflow ve forumlarda hedef", 'site:stackoverflow.com "{domain}" | site:serverfault.com "{domain}" | site:superuser.com "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Forgejo/Gitea uzerinde hedef", 'site:gitea.com "{domain}" | site:codeberg.org "{domain}" | site:sourceforge.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Exposed kaynak kod dosyalari", 'inurl:src/main/java | inurl:src/app | inurl:.php.bak | inurl:.jsp.bak | inurl:.aspx.bak', CAT, "site", ("source", "backup"), "low")
D("Kaynak haritalari ve paket dosyalari", 'inurl:.map | inurl:webpack | inurl:bundle.js.map', CAT, "site", ("source",), "low")
D("Yapilandirma ve kaynak dosyalarinda parola", 'inurl:config intext:password | inurl:settings intext:password | inurl:.env intext:password', CAT, "site", ("source", "creds"), "high")
D("Hedefin dokumantasyon ve wiki sayfalari", 'site:readthedocs.io "{name}" | site:notion.site "{domain}" | site:confluence.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Hedefin Trello ve proje panolari", 'site:trello.com "{domain}" | site:trello.com "{name}" | site:*.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Google Docs ve Sheets sizintilari", 'site:docs.google.com "{domain}" | site:docs.google.com "{name}" | site:drive.google.com "{domain}"', CAT, "global", ("source", "osint"), "medium")

# ---------------------------------------------------------------------------
# 13) OSINT & Sosyal
# ---------------------------------------------------------------------------
CAT = "OSINT & Sosyal"
D("LinkedIn calisanlari", 'site:linkedin.com/in "{domain}" | site:linkedin.com/company "{name}" | site:linkedin.com "at {name}"', CAT, "global", ("osint", "social"), "low")
D("Sosyal medya hesaplari", 'site:twitter.com "{name}" | site:x.com "{name}" | site:instagram.com "{name}" | site:facebook.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("YouTube ve video icerikleri", 'site:youtube.com "{domain}" | site:youtube.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("Reddit ve forum tartismalari", 'site:reddit.com "{domain}" | site:reddit.com "{name}" | site:news.ycombinator.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("E-posta adresleri", '"{domain}" "@{domain}" email | "{domain}" intext:"@" ext:txt | "{domain}" intext:"@{domain}"', CAT, "global", ("osint", "email"), "medium")
D("Telefon numaralari", '"{domain}" ("telefon" | "phone" | "tel:") | intext:"+90" "{domain}"', CAT, "global", ("osint", "pii"), "low")
D("E-posta adresi listeleri", 'ext:csv | ext:xls | ext:xlsx intext:"@{domain}"', CAT, "global", ("osint", "email", "pii"), "high")
D("Hedef domain geçen dosyalar", 'intext:"{domain}" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx) -site:{domain}', CAT, "global", ("osint", "docs"), "low")
D("Sirket ve mali bilgiler", '"{name}" ("vergi" | "ticaret sicil" | "annual report" | "financial statement" | "yatirimci") (ext:pdf | ext:xls | ext:doc)', CAT, "global", ("osint", "finance"), "low")
D("Is ilanlari ve teknoloji yigini", '"{name}" (site:kariyer.net | site:linkedin.com/jobs | site:indeed.com | site:glassdoor.com)', CAT, "global", ("osint",), "low")
D("Sizdirilmis veri ve breach ifadeleri", '"{domain}" ("breach" | "leak" | "leaked" | "sizinti" | "dump" | "combolist")', CAT, "global", ("osint", "breach", "creds"), "medium")
D("Sosyal medya ve kullanici adi aramasi", '"{name}" ("instagram" | "twitter" | "github" | "linkedin") -site:{domain}', CAT, "global", ("osint", "social"), "low")
D("Hedefin mobil uygulamalari", 'site:play.google.com "{name}" | site:apps.apple.com "{name}"', CAT, "global", ("osint", "mobile"), "low")
D("Hedefin alt alan adlari (global)", 'site:*.{domain} -site:www.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Hedefin alt-alt alan adlari", 'site:*.*.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Hedefin dosya sunuculari", 'site:*.{domain} (intitle:"index of" | inurl:ftp | inurl:files | inurl:download)', CAT, "global", ("osint", "listing"), "medium")

# ---------------------------------------------------------------------------
# 14) Web Zafiyet & Bug Bounty
# ---------------------------------------------------------------------------
CAT = "Web Zafiyet & Bug Bounty"
D("Acik yonlendirme (open redirect)", 'inurl:redir | inurl:url= | inurl:redirect | inurl:return | inurl:returnUrl | inurl:next= | inurl:dest= | inurl:continue=', CAT, "site", ("bugbounty", "redirect"), "medium")
D("SQL enjeksiyonuna aday parametreler", 'inurl:.php?id= | inurl:.asp?id= | inurl:.jsp?id= | inurl:?id= | inurl:?cat= | inurl:?product=', CAT, "site", ("bugbounty", "sqli"), "medium")
D("LFI ve dosya yolu parametreleri", 'inurl:file= | inurl:page= | inurl:path= | inurl:include= | inurl:dir= | inurl:template= | inurl:view=', CAT, "site", ("bugbounty", "lfi"), "medium")
D("Dosya yukleme uclari", 'inurl:upload | inurl:uploadfile | inurl:fileupload | inurl:upload.php | inurl:upload.aspx | intitle:"Upload"', CAT, "site", ("bugbounty", "upload"), "low")
D("Yonetim ve kurulum dosyalari", 'inurl:install | inurl:setup | inurl:upgrade | inurl:readme | inurl:license | inurl:changelog', CAT, "site", ("bugbounty", "info"), "low")
D("Yedek ve kaynak kod dosyalari (web)", 'inurl:.bak | inurl:.old | inurl:.orig | inurl:backup | inurl:copy | inurl:temp', CAT, "site", ("bugbounty", "backup"), "medium")
D("Apache Struts ve Java uclari", 'ext:action | ext:struts | ext:do | inurl:.action | inurl:struts2', CAT, "site", ("bugbounty", "java"), "medium")
D("WSDL ve SOAP servisleri", 'inurl:wsdl | inurl:asmx?wsdl | inurl:svc?wsdl | inurl:service?wsdl | ext:wsdl', CAT, "site", ("bugbounty", "api"), "low")
D("API ve gelistirici uclari", 'inurl:/api/ | inurl:/v1/ | inurl:/v2/ | inurl:apikey | inurl:api-key | inurl:token', CAT, "site", ("bugbounty", "api"), "medium")
D("Web socket ve yapilandirma uclari", 'inurl:socket.io | inurl:/ws | inurl:websocket | inurl:graphql', CAT, "site", ("bugbounty", "api"), "low")
D("CORS ve crossdomain yapilandirmasi", 'inurl:crossdomain.xml | inurl:clientaccesspolicy.xml | intext:"Access-Control-Allow-Origin"', CAT, "site", ("bugbounty", "config"), "low")
D("Robots, sitemap ve guvenlik dosyalari", 'inurl:robots.txt | inurl:sitemap.xml | inurl:.well-known/security.txt | inurl:humans.txt', CAT, "site", ("bugbounty", "info"), "low")
D("Kaynak kod ve yorum izleri", 'intext:"TODO" | intext:"FIXME" | intext:"password" (ext:js | ext:map | ext:bak | ext:txt)', CAT, "site", ("bugbounty", "source"), "low")
D("PHP info ve test dosyalari", 'inurl:phpinfo.php | inurl:test.php | inurl:info.php | inurl:debug.php | inurl:adminer.php', CAT, "site", ("bugbounty", "php"), "medium")
D("SSRF ve URL parametreleri", 'inurl:url= | inurl:uri= | inurl:link= | inurl:src= | inurl:dest= | inurl:redirect=', CAT, "site", ("bugbounty", "ssrf"), "low")
D("XSS ve yansima parametreleri", 'inurl:q= | inurl:search= | inurl:query= | inurl:s= | inurl:keyword= | inurl:message=', CAT, "site", ("bugbounty", "xss"), "low")
D("IDOR ve nesne referanslari", 'inurl:id= | inurl:user= | inurl:uid= | inurl:account= | inurl:profile= | inurl:order=', CAT, "site", ("bugbounty", "idor"), "low")
D("Dosya indirme ve rapor uclari", 'inurl:download | inurl:export | inurl:report | inurl:pdf | inurl:print', CAT, "site", ("bugbounty",), "low")
D("Zafiyetli eski bilesenler", 'inurl:wp-content/plugins | inurl:wp-content/themes | inurl:components/com_ | inurl:modules/mod_ | inurl:typo3conf', CAT, "site", ("bugbounty", "cms"), "medium")
D("Joomla ve Drupal izleri", 'inurl:index.php?option=com_ | inurl:components/com_ | inurl:sites/default/files | inurl:misc/drupal.js', CAT, "site", ("bugbounty", "cms"), "low")
D("WordPress izleri", 'inurl:wp-content | inurl:wp-includes | inurl:wp-json | inurl:xmlrpc.php | inurl:wp-config', CAT, "site", ("bugbounty", "wordpress"), "low")
D("FortiGate, Citrix ve VPN zafiyet izleri", 'intitle:"FortiGate" | intitle:"Citrix Gateway" | intitle:"Pulse Secure" | intitle:"GlobalProtect"', CAT, "global", ("bugbounty", "network"), "low", profiles=("bugbounty",))
D("Acik dizin ve dosya listeleme (web)", 'intitle:"index of" inurl:admin | intitle:"index of" inurl:backup | intitle:"index of" inurl:config', CAT, "inurl", ("bugbounty", "listing"), "medium")
D("GraphQL introspection ve API", 'inurl:graphql?query= | inurl:graphiql | inurl:playground | intext:"GraphQL"', CAT, "site", ("bugbounty", "api"), "low")
D("Mobil ve manifest dosyalari", 'inurl:assetlinks.json | inurl:apple-app-site-association | inurl:.well-known | inurl:manifest.json', CAT, "site", ("bugbounty",), "low")
D("Kritik yapilandirma sizintilari", 'ext:env | ext:ini | ext:conf | ext:cfg | ext:yml | ext:yaml | ext:json inurl:config', CAT, "site", ("bugbounty", "config"), "high", quick=True)
D("Kaynak kod haritalari ve gizli anahtar", 'inurl:main.js | inurl:app.js | inurl:bundle.js intext:"apiKey" | intext:"secret"', CAT, "site", ("bugbounty", "api", "secret"), "low")
D("Acik metrik ve izleme uclari", 'inurl:metrics | inurl:healthz | inurl:actuator/health | inurl:debug/vars | inurl:status', CAT, "site", ("bugbounty", "devops"), "low")

# ---------------------------------------------------------------------------
# 15) Ag & Altyapi Bilgisi
# ---------------------------------------------------------------------------
CAT = "Ag & Altyapi Bilgisi"
D("Hedefin sertifika ve alan adi kayitlari", 'site:crt.sh "{domain}" | site:search.censys.io "{domain}" | site:shodan.io "{domain}"', CAT, "global", ("osint", "network"), "low")
D("Hedefin IP ve altyapi izleri", 'intext:"{domain}" (intext:"nameserver" | intext:"DNS" | intext:"A record" | intext:"MX record")', CAT, "global", ("osint", "network"), "low")
D("Hedefin mX ve TXT kayitlari", '"{domain}" ("MX" | "TXT" | "SPF" | "DKIM" | "DMARC")', CAT, "global", ("osint", "email"), "low")
D("Hedefin CDN ve proxy izleri", '"{domain}" ("cloudflare" | "akamai" | "fastly" | "cloudfront" | "incaprule")', CAT, "global", ("osint", "network"), "low")
D("Hedefin calistigi teknolojiler", 'site:builtwith.com "{domain}" | site:wappalyzer.com "{domain}" | site:stackshare.io "{name}"', CAT, "global", ("osint", "tech"), "low")
D("Hedefin sizdirilmis kimlik bilgileri (dehash)", '"{domain}" ("dehashed" | "haveibeenpwned" | "leakcheck" | "snusbase" | "combolist")', CAT, "global", ("osint", "breach"), "medium")
D("Hedefin kod depolarindaki gizli anahtarlar", '"{domain}" ("api_key" | "apikey" | "secret" | "password" | "token") site:github.com', CAT, "global", ("osint", "secret", "github"), "high")
D("Hedefin konum ve iletisim bilgileri", '"{name}" ("adres" | "address" | "merkez" | "headquarters" | "contact")', CAT, "global", ("osint",), "low")
D("Hedefin sosyal medya ve haberleri", '"{name}" ("haber" | "news" | "press release" | "basin" | "duyuru")', CAT, "global", ("osint", "news"), "low")
D("Hedefin mobil uygulama ve API anahtarlari", '"{domain}" ("google-services.json" | "GoogleService-Info.plist" | "API_KEY")', CAT, "global", ("osint", "secret", "mobile"), "medium")

# Kisa bir kategori esleme tablosu (profil turetimi icin)
CATEGORY_PROFILE_HINTS = {
    "Dizin Listeleme": ("exposed", "bugbounty"),
    "Yedek & Eski Dosyalar": ("exposed", "bugbounty"),
    "Yapilandirma & Sirlar": ("exposed", "creds", "bugbounty"),
    "Kimlik Bilgileri": ("creds", "exposed"),
    "Veritabani & Loglar": ("exposed", "bugbounty"),
    "Dokumanlar": ("exposed", "osint"),
    "Giris & Yonetim Panelleri": ("admin", "bugbounty"),
    "Web Sunucu & Hata Mesajlari": ("bugbounty", "exposed"),
    "Cihazlar & IoT": ("admin", "osint"),
    "Bulut & Depolama": ("exposed", "osint", "bugbounty"),
    "DevOps & Altyapi": ("admin", "bugbounty", "exposed"),
    "Kaynak Kod & Sizinti": ("osint", "exposed"),
    "OSINT & Sosyal": ("osint",),
    "Web Zafiyet & Bug Bounty": ("bugbounty",),
    "Ag & Altyapi Bilgisi": ("osint",),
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
