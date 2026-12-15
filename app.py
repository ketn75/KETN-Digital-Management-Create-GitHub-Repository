import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime
from functools import wraps
from flask import Flask, request, redirect, url_for, session, flash, render_template_string, send_from_directory, abort
from werkzeug.utils import secure_filename

ROOT = os.path.dirname(__file__)
DATA = os.environ.get("KETN_DATA_DIR", ROOT)
os.makedirs(DATA, exist_ok=True)
UPLOADS = os.path.join(DATA, "uploads")
os.makedirs(UPLOADS, exist_ok=True)
DB = os.path.join(DATA, "ketn.db")
app = Flask(__name__)
app.secret_key = os.environ.get("KETN_SECRET_KEY") or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=20*1024*1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("RENDER") == "true")
ALLOWED = {"png", "jpg", "jpeg", "webp", "gif", "pdf", "doc", "docx", "zip", "mp4"}

def db():
    # Allow concurrent requests to wait briefly for SQLite's single-writer lock
    # instead of failing immediately with "database is locked".
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=30000")
    c.execute("PRAGMA foreign_keys=ON")
    return c

def rows(sql, args=()):
    c = db()
    result = c.execute(sql, args).fetchall()
    c.close()
    return result

def password_hash(value):
    salt = secrets.token_hex(16)
    value_hash = hashlib.pbkdf2_hmac("sha256", value.encode(), salt.encode(), 250000).hex()
    return salt + "$" + value_hash

def password_check(value, stored):
    try:
        salt, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", value.encode(), salt.encode(), 250000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def init_db():
    c = db()
    # WAL improves reader/writer coexistence for the live multi-threaded service.
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'client', created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT, description TEXT, price REAL DEFAULT 0, active INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS portfolio(id INTEGER PRIMARY KEY, title TEXT NOT NULL, category TEXT, description TEXT, image TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS inquiries(id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, service TEXT, message TEXT, status TEXT DEFAULT 'New', created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, client_id INTEGER, title TEXT NOT NULL, service TEXT, description TEXT, status TEXT DEFAULT 'Planning', progress INTEGER DEFAULT 0, due_date TEXT);
    CREATE TABLE IF NOT EXISTS quotes(id INTEGER PRIMARY KEY, client_id INTEGER, title TEXT, amount REAL DEFAULT 0, currency TEXT DEFAULT 'KES', reference TEXT, client_name TEXT, status TEXT DEFAULT 'Draft', notes TEXT);
    CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, client_id INTEGER, title TEXT, amount REAL DEFAULT 0, status TEXT DEFAULT 'Unpaid', due_date TEXT, notes TEXT);
    CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, client_id INTEGER, project_id INTEGER, filename TEXT, original TEXT, description TEXT);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    """)
    # Backward-compatible quote-field migrations for the existing live database.
    quote_columns = {row["name"] for row in c.execute("PRAGMA table_info(quotes)").fetchall()}
    if "currency" not in quote_columns:
        c.execute("ALTER TABLE quotes ADD COLUMN currency TEXT DEFAULT 'KES'")
    if "reference" not in quote_columns:
        c.execute("ALTER TABLE quotes ADD COLUMN reference TEXT")
    if "client_name" not in quote_columns:
        c.execute("ALTER TABLE quotes ADD COLUMN client_name TEXT")

    if not c.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        admin_password = os.environ.get("ADMIN_INITIAL_PASSWORD", "").strip()
        if admin_password:
            admin_email = os.environ.get("ADMIN_EMAIL", "admin@ketndigital.com").strip().lower()
            c.execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')",
                      ("KETN Administrator", admin_email, password_hash(admin_password)))
    if not c.execute("SELECT 1 FROM services LIMIT 1").fetchone():
        services = [
            ("Graphic Design","Creative","Posters, flyers, banners and social media artwork",1500),
            ("Branding & Identity","Creative","Logos, brand identity and company profiles",5000),
            ("Website Development","Web","Business websites, ecommerce and landing pages",15000),
            ("System Development","Software","Custom management systems and dashboards",25000),
            ("Digital Marketing","Marketing","Campaigns and social media content",5000),
            ("IT Solutions","Technology","Technical support and digital consulting",2000),
            ("Video & Multimedia","Media","Promotional videos and motion graphics",5000)]
        c.executemany("INSERT INTO services(name,category,description,price) VALUES(?,?,?,?)", services)
    # Seed the uploaded SDA quotation once as a draft in the admin quotation register.
    sda_reference = "KETN/SDA/2026/001"
    sda_title = "SDA Adventure Hub – Phase One Digital Management System"
    if not c.execute("SELECT 1 FROM quotes WHERE reference=? OR title=?", (sda_reference, sda_title)).fetchone():
        sda_user = c.execute(
            "SELECT id FROM users WHERE role='client' AND (lower(name) LIKE '%sda%' OR lower(email) LIKE '%sda%') ORDER BY id LIMIT 1"
        ).fetchone()
        sda_notes = """Prepared for: Seventh-day Adventist (SDA) – Zimbabwe
Quotation reference: KETN/SDA/2026/001
Date: 15 December 2026
Currency: United States Dollars (USD)

PURPOSE
Limited, practical first phase of the SDA Adventure Hub digital management system. It provides a usable foundation for administration, member records, programme activity tracking and event coordination while keeping the initial investment controlled. This is not a quotation for the complete national digital transformation platform; further modules can be scoped and priced separately after SDA has used Phase One.

PHASE ONE SCOPE
User accounts and access: secure login and password management; role-based access for National, Conference, District and Club administrators, plus authorised teachers or programme staff; basic access boundaries based on each user's assigned organisational level.
Organisation administration: create and maintain the agreed national, conference, district and club structure; create, update, deactivate and manage staff accounts within authorised permissions; basic administrative directory.
Member registration: register and maintain Adventurer and Pathfinder records; capture agreed basic details, class/programme information, parent or guardian contacts and consent fields where applicable; search and view member records according to permissions.
Programme activity tracking: record activities and progress against agreed starter requirement lists; add activity notes and evidence references; basic review workflow to approve submissions or return them for changes with feedback.
Events and basic reports: create and manage events with date, venue, description and organisational scope; basic dashboard totals and summaries for members, organisational units, activities and events.
Deployment and handover: configure one production deployment on hosting and database accounts owned by SDA; configure the agreed production database and baseline application security; configure backups where supported by the selected provider plan; deliver source code, deployment notes, administrator guide and technical handover guide; one remote administrator/IT training and handover session.

PRICE SCHEDULE (USD)
Requirements confirmation and solution planning: $5,000.00
Core application and access controls: $14,000.00
Organisation administration and member registration: $12,000.00
Programme activity tracking: $10,000.00
Events and basic reporting: $7,000.00
Database, deployment and baseline security: $7,000.00
Testing, documentation, training and handover: $6,000.00
Project coordination and delivery contingency: $4,000.00
TOTAL PHASE ONE PRICE: $65,000.00

EXCLUSIONS
Full national-scale enterprise platform with every proposed module or advanced workflow; native Android/iOS applications; SMS, WhatsApp, email campaign or paid notification services and message charges; online payments, accounting, payroll, procurement or inventory management; third-party government, church, school or payment-system integrations; advanced analytics, customised national statistical reporting or business intelligence; large-scale historical data cleansing or migration beyond an agreed starter import; large-scale secure document/evidence storage, video hosting or unlimited uploads; independent penetration testing or formal security certification unless separately commissioned; domain, hosting, managed database, paid security subscriptions, email services and other third-party recurring charges; travel, accommodation, hardware, connectivity and applicable taxes or duties.

INFRASTRUCTURE AND RECURRING COSTS (INDICATIVE, PAID DIRECTLY BY SDA)
Domain: $12–$25 per year.
Application hosting: approximately $25 per month.
Managed PostgreSQL database: approximately $19 per month for starter 1 GB tier.
Backup/storage allowance: approximately $10–$30 per month.
Basic DNS, SSL and baseline DDoS protection: free tier may be sufficient initially.
These are indicative planning allowances, not supplier quotations or guaranteed prices. Actual costs depend on provider, traffic, storage, backup retention, capacity and taxes. They are separate from the USD 65,000 implementation price.

DELIVERY AND PAYMENT MILESTONES
Estimated delivery: approximately 16–20 weeks from contract signing, commencement payment, requirements confirmation and receipt of required SDA content and decisions. The detailed schedule will be confirmed at requirements sign-off.
30% – Contract signing and project commencement: $19,500.00
30% – Approval of core application and administration modules: $19,500.00
30% – User acceptance testing and deployment readiness: $19,500.00
10% – Final handover, documentation and training: $6,500.00

TESTING, ACCEPTANCE AND WARRANTY
KETN Management will demonstrate the agreed Phase One functions in a test environment. SDA will nominate representatives to review the system against a jointly agreed acceptance checklist. Correction of reproducible defects in the delivered scope is included for 30 days after formal acceptance. New features, changed workflows, integrations and enhancements are not defects and will be quoted separately. SDA will appoint a system owner and IT administrator to oversee accounts, provider billing, user administration and routine operations after handover.

OWNERSHIP AND HANDOVER
Upon full payment, KETN Management will deliver the agreed source code, database schema and project documentation and transfer the project intellectual-property rights created specifically for this engagement, subject to the final signed agreement. Third-party and open-source components remain subject to their own licences and terms. The domain, hosting and database accounts will be registered in SDA's name. KETN Management will receive only the access needed to perform the contracted work. Optional post-handover maintenance and support can be arranged under a separate agreement.

CONDITIONS
Quotation validity: 30 calendar days from 15 December 2026. All amounts are in USD. Applicable taxes, duties and bank charges are excluded unless stated otherwise. Work begins after written acceptance, contract signing and receipt of the commencement payment. SDA will provide timely access to decision-makers, approved programme content, organisational structure, policies and any authorised data for migration. The final feature list and acceptance checklist will be signed off before the main build begins. Scope, schedule or third-party cost changes require written approval.

APPROVAL
Acceptance confirms agreement to proceed with the Phase One scope and commercial conditions, subject to a formal development agreement.
For KETN Management: Name / Signature / Date.
For SDA Zimbabwe: Name / Signature / Date.
"""
        c.execute(
            "INSERT INTO quotes(client_id,title,amount,currency,reference,client_name,status,notes) VALUES(?,?,?,?,?,?,?,?)",
            (sda_user["id"] if sda_user else None, sda_title, 65000.00, "USD", sda_reference,
             "Seventh-day Adventist (SDA) – Zimbabwe", "Draft", sda_notes)
        )

    c.execute("INSERT OR IGNORE INTO settings VALUES('company_name','KETN DIGITAL MANAGEMENT')")
    c.execute("INSERT OR IGNORE INTO settings VALUES('tagline','Creative. Digital. Intelligent.')")
    c.commit()
    c.close()

init_db()

def current_user():
    if not session.get("uid"):
        return None
    return rows("SELECT id,name,email,role FROM users WHERE id=?", (session["uid"],))[0]

def require_login(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def require_admin(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

SHELL = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#f6f7fb"><meta name="description" content="KETN Digital Management creates bold graphic designs, professional websites, branding and custom business systems."><title>{{title}} | KETN Digital Management</title><link rel="preconnect" href="https://images.unsplash.com"><link rel="stylesheet" href="{{url_for('static',filename='style.css')}}"></head><body class="{{ 'admin-theme' if admin_theme else 'light-theme' }}">
<nav class="site-nav"><a class="brand" href="/"><span class="brand-mark">K</span><span>KETN <small>DIGITAL MANAGEMENT</small></span></a><div class="links"><a href="/services">Services</a><a href="/portfolio">Portfolio</a><a href="/contact">Contact</a>{% if me %}<a href="/dashboard">Dashboard</a><a href="/logout">Logout</a>{% else %}<a href="/login">Login</a><a class="btn small" href="/register">Client portal</a>{% endif %}</div></nav>
{% for cat,msg in get_flashed_messages(with_categories=true) %}<p class="flash {{cat}}">{{msg}}</p>{% endfor %}<main>{{body|safe}}</main><footer><b>KETN DIGITAL MANAGEMENT</b><span>Creative. Digital. Intelligent. · © {{year}}</span></footer></body></html>"""

def page(title, body, **context):
    me = current_user()
    body_html = render_template_string(body, me=me, **context)
    return render_template_string(SHELL, title=title, body=body_html, me=me,
                                  admin_theme=request.path.startswith("/admin"), year=datetime.now().year)

@app.get("/health")
def health():
    return {"status":"ok","service":"KETN Digital Management"}, 200

@app.get("/uploads/<path:name>")
def public_upload(name):
    # Only portfolio images are public; client deliverables remain behind authenticated downloads.
    if not rows("SELECT 1 FROM portfolio WHERE image=?", (name,)):
        abort(404)
    return send_from_directory(UPLOADS, name)

@app.get("/")
def home():
    return page("Home", """<section class="hero hero-home"><div class="hero-copy"><p class="eyebrow">CREATIVE • DIGITAL • INTELLIGENT</p><h1>Make your brand <em>impossible to ignore.</em></h1><p>We design attention-grabbing posters, build professional websites and create smart systems that move businesses forward.</p><div class="hero-actions"><a class="btn" href="/contact">Start a project <span>↗</span></a><a class="btn btn-outline" href="/portfolio">Explore our work</a></div><div class="hero-proof"><span><b>Creative design</b><small>Posters & branding</small></span><span><b>Digital solutions</b><small>Websites & systems</small></span><span><b>Business support</b><small>IT & marketing</small></span></div></div><div class="hero-visual"><div class="hero-image-main"><img src="https://images.unsplash.com/photo-1558655146-9f40138edfeb?auto=format&fit=crop&w=1000&q=85" alt="Colourful creative graphic design work"></div><div class="hero-image-small"><img src="https://images.unsplash.com/photo-1498050108023-c5249f4df085?auto=format&fit=crop&w=700&q=85" alt="Website development on a computer"></div><div class="floating-tag"><span class="tag-dot"></span> Ideas into impact</div></div></section>
    <section class="intro-strip"><span>DESIGN THAT GETS NOTICED</span><span>WEBSITES THAT WORK</span><span>SYSTEMS THAT SAVE TIME</span></section>
    <section class="content-section"><div class="section-heading"><div><p class="eyebrow">WHAT WE DO</p><h2>Everything digital, under one roof.</h2></div><a href="/services" class="text-link">View all services ↗</a></div><div class="grid service-grid">{% for s in services %}<article class="service-card"><div class="service-icon">{% if 'Design' in s.name or 'Brand' in s.name %}✦{% elif 'Website' in s.name %}⌘{% elif 'System' in s.name %}▦{% elif 'Video' in s.name %}▶{% elif 'Marketing' in s.name %}↗{% else %}⌁{% endif %}</div><small>{{s.category}}</small><h3>{{s.name}}</h3><p>{{s.description}}</p><a href="/contact" class="text-link">Request this service →</a></article>{% endfor %}</div></section>
    <section class="portfolio-preview"><div class="section-heading"><div><p class="eyebrow">OUR CREATIVE SHOWCASE</p><h2>Ideas brought to life.</h2><p class="section-lead">A glimpse of the visual direction and digital experiences we can create for your business.</p></div><a href="/portfolio" class="text-link">View portfolio ↗</a></div><div class="showcase-grid"><a class="showcase-card showcase-tall" href="/portfolio"><img src="https://images.unsplash.com/photo-1558655146-9f40138edfeb?auto=format&fit=crop&w=1000&q=85" alt="Bold graphic design concept"><span><small>CONCEPT SHOWCASE</small><b>Posters & campaign design</b></span></a><a class="showcase-card" href="/portfolio"><img src="https://images.unsplash.com/photo-1507238691740-187a5b1d37b8?auto=format&fit=crop&w=900&q=85" alt="Website design workspace"><span><small>CONCEPT SHOWCASE</small><b>Web design & development</b></span></a><a class="showcase-card" href="/portfolio"><img src="https://images.unsplash.com/photo-1634942536790-253d6f4f2e4e?auto=format&fit=crop&w=900&q=85" alt="Brand identity inspiration"><span><small>CONCEPT SHOWCASE</small><b>Brand identity & graphics</b></span></a></div><p class="concept-note">Images shown as concept inspiration. Client projects will be added to the portfolio as work is completed.</p></section>
    <section class="cta cta-light"><div><p class="eyebrow">HAVE AN IDEA?</p><h2>Let's make something people remember.</h2><p>Tell us what you want to build. We'll help you take it from idea to reality.</p></div><a class="btn" href="/contact">Talk to our team ↗</a></section>""",
    services=rows("SELECT * FROM services WHERE active=1 ORDER BY id LIMIT 6"))

@app.get("/services")
def services():
    return page("Services", """<section class="page-hero"><p class="eyebrow">OUR EXPERTISE</p><h1>Digital services built around your goals.</h1><p>From the first design to the finished digital product, we help your business show up professionally.</p></section><section class="content-section"><div class="grid service-grid">{% for s in services %}<article class="service-card"><div class="service-icon">{% if 'Design' in s.name or 'Brand' in s.name %}✦{% elif 'Website' in s.name %}⌘{% elif 'System' in s.name %}▦{% elif 'Video' in s.name %}▶{% elif 'Marketing' in s.name %}↗{% else %}⌁{% endif %}</div><small>{{s.category}}</small><h2>{{s.name}}</h2><p>{{s.description}}</p><b class="price-label">From KSh {{'{:,.0f}'.format(s.price)}}</b><p><a class="text-link" href="/contact">Request this service →</a></p></article>{% endfor %}</div></section>""",
                services=rows("SELECT * FROM services WHERE active=1 ORDER BY id"))

@app.get("/portfolio")
def portfolio():
    return page("Portfolio", """<section class="page-hero"><p class="eyebrow">SELECTED WORK & CREATIVE INSPIRATION</p><h1>Good design makes people stop and look.</h1><p>Explore our creative direction across graphic design, branding, websites and digital products.</p></section><section class="content-section"><div class="grid portfolio-grid">{% for w in works %}<article class="portfolio-card">{% if w.image %}<img src="/uploads/{{w.image}}" alt="{{w.title}}">{% endif %}<div class="portfolio-card-copy"><small>{{w.category or 'CLIENT PROJECT'}}</small><h2>{{w.title}}</h2><p>{{w.description}}</p></div></article>{% endfor %}</div><div class="section-heading concept-heading"><div><p class="eyebrow">CREATIVE DIRECTION</p><h2>Concept showcase</h2><p class="section-lead">Illustrative visual references showing the type of work KETN can create. These are inspiration samples, not claimed client commissions.</p></div></div><div class="grid portfolio-grid"><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1558655146-9f40138edfeb?auto=format&fit=crop&w=1000&q=85" alt="Bold colourful poster and graphic design inspiration"><div class="portfolio-card-copy"><small>GRAPHIC DESIGN · SAMPLE</small><h2>Poster & campaign visuals</h2><p>Bold creative layouts for events, promotions and social media campaigns.</p></div></article><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1634942536790-253d6f4f2e4e?auto=format&fit=crop&w=1000&q=85" alt="Brand identity and stationery inspiration"><div class="portfolio-card-copy"><small>BRANDING · SAMPLE</small><h2>Brand identity concepts</h2><p>Consistent visual identities that help businesses look recognisable and professional.</p></div></article><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1507238691740-187a5b1d37b8?auto=format&fit=crop&w=1000&q=85" alt="Website design and digital portfolio inspiration"><div class="portfolio-card-copy"><small>WEB DEVELOPMENT · SAMPLE</small><h2>Modern business websites</h2><p>Clean responsive experiences designed to turn visitors into inquiries.</p></div></article><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1460925895917-afdab827c52f?auto=format&fit=crop&w=1000&q=85" alt="Business analytics dashboard inspiration"><div class="portfolio-card-copy"><small>SOFTWARE · SAMPLE</small><h2>Business systems & dashboards</h2><p>Useful digital tools that organise information and make daily work easier.</p></div></article><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1498050108023-c5249f4df085?auto=format&fit=crop&w=1000&q=85" alt="Website developer workstation"><div class="portfolio-card-copy"><small>TECHNOLOGY · SAMPLE</small><h2>Digital solutions</h2><p>Practical technology services and development for growing organisations.</p></div></article><article class="portfolio-card"><img src="https://images.unsplash.com/photo-1550745165-9bc0b252726f?auto=format&fit=crop&w=1000&q=85" alt="Creative multimedia and digital content inspiration"><div class="portfolio-card-copy"><small>MULTIMEDIA · SAMPLE</small><h2>Digital content & media</h2><p>Visual storytelling and promotional content to support your brand online.</p></div></article></div><div class="portfolio-cta"><h2>Need something like this for your business?</h2><a class="btn" href="/contact">Request a project ↗</a></div></section>""",
                works=rows("SELECT * FROM portfolio ORDER BY id DESC"))

@app.get("/quotation/sda-phase-one")
def sda_phase_one_quotation():
    record = rows("SELECT * FROM quotes WHERE reference=?", ("KETN/SDA/2026/001",))
    if not record:
        abort(404)
    quotation = record[0]
    price_items = [
        ("Requirements confirmation and solution planning", "5,000.00"),
        ("Core application and access controls", "14,000.00"),
        ("Organisation administration and member registration", "12,000.00"),
        ("Programme activity tracking", "10,000.00"),
        ("Events and basic reporting", "7,000.00"),
        ("Database, deployment and baseline security", "7,000.00"),
        ("Testing, documentation, training and handover", "6,000.00"),
        ("Project coordination and delivery contingency", "4,000.00"),
    ]
    milestones = [
        ("30% – Contract signing and project commencement", "19,500.00"),
        ("30% – Approval of core application and administration modules", "19,500.00"),
        ("30% – User acceptance testing and deployment readiness", "19,500.00"),
        ("10% – Final handover, documentation and training", "6,500.00"),
    ]
    return page("SDA Adventure Hub – Phase One Quotation", """<section class="quotation-page">
    <div class="quotation-toolbar"><span class="eyebrow">KETN MANAGEMENT · CONFIDENTIAL</span><button class="btn" type="button" onclick="window.print()">Print / Save as PDF</button></div>
    <article class="quotation-sheet">
      <div class="quotation-head"><div><p class="eyebrow">OFFICIAL QUOTATION</p><h1>KETN MANAGEMENT</h1><p>SDA Adventure Hub<br><b>Phase One Digital Management System</b><br>Prepared by KETN Management</p></div><div class="quotation-meta"><b>{{quotation.reference}}</b><span>15 December 2026</span><span>Prepared for: {{quotation.client_name}}</span><span>Currency: United States Dollars (USD)</span><span class="draft-stamp">DRAFT · FOR REVIEW</span></div></div>
      <h2>1. Purpose</h2><p>This quotation covers a limited, practical first phase of the SDA Adventure Hub digital management system. It provides a usable foundation for administration, member records, programme activity tracking and event coordination while keeping the initial investment controlled. This is not a quotation for the complete national digital transformation platform. Further modules can be scoped and priced separately after SDA has used Phase One.</p>
      <h2>2. Phase One scope</h2>
      <h3>User accounts and access</h3><ul><li>Secure login and password management.</li><li>Role-based access for National, Conference, District and Club administrators, plus authorised teachers or programme staff.</li><li>Basic access boundaries based on each user's assigned organisational level.</li></ul>
      <h3>Organisation administration</h3><ul><li>Create and maintain the agreed national, conference, district and club structure.</li><li>Create, update, deactivate and manage staff accounts within authorised permissions.</li><li>Basic administrative directory.</li></ul>
      <h3>Member registration</h3><ul><li>Register and maintain Adventurer and Pathfinder records.</li><li>Capture agreed basic details, class/programme information, parent or guardian contacts and consent fields where applicable.</li><li>Search and view member records according to permissions.</li></ul>
      <h3>Programme activity tracking</h3><ul><li>Record activities and progress against agreed starter requirement lists.</li><li>Add activity notes and evidence references.</li><li>Basic review workflow to approve submissions or return them for changes with feedback.</li></ul>
      <h3>Events and basic reports</h3><ul><li>Create and manage events with date, venue, description and organisational scope.</li><li>Basic dashboard totals and summaries for members, organisational units, activities and events.</li></ul>
      <h3>Deployment and handover</h3><ul><li>Configure one production deployment on hosting and database accounts owned by SDA.</li><li>Configure the agreed production database and baseline application security.</li><li>Configure backups where supported by the selected provider plan.</li><li>Deliver source code, deployment notes, administrator guide and technical handover guide.</li><li>One remote administrator/IT training and handover session.</li></ul>
      <h2>3. Price schedule</h2><div class="tablewrap"><table><tr><th>Description</th><th class="amount-col">Amount (USD)</th></tr>{% for item,amount in price_items %}<tr><td>{{item}}</td><td class="amount-col">$ {{amount}}</td></tr>{% endfor %}<tr class="total-row"><td>TOTAL PHASE ONE PRICE</td><td class="amount-col">$ 65,000.00</td></tr></table></div><p class="fine-print">Any work outside this scope requires a written change request, revised cost and approval by both parties before work begins.</p>
      <h2>4. Exclusions</h2><ul><li>Full national-scale enterprise platform with every proposed module or advanced workflow.</li><li>Native Android/iOS applications.</li><li>SMS, WhatsApp, email campaign or paid notification services and message charges.</li><li>Online payments, accounting, payroll, procurement or inventory management.</li><li>Third-party government, church, school or payment-system integrations.</li><li>Advanced analytics, customised national statistical reporting or business intelligence.</li><li>Large-scale historical data cleansing or migration beyond an agreed starter import.</li><li>Large-scale secure document/evidence storage, video hosting or unlimited uploads.</li><li>Independent penetration testing or formal security certification unless separately commissioned.</li><li>Domain, hosting, managed database, paid security subscriptions, email services and other third-party recurring charges.</li><li>Travel, accommodation, hardware, connectivity and applicable taxes or duties.</li></ul>
      <h2>5. Infrastructure and recurring costs</h2><p>SDA will create and own the domain registrar, hosting, database and security-service accounts and pay providers directly. KETN Management will configure the agreed services as part of implementation.</p><div class="tablewrap"><table><tr><th>Service</th><th>Indicative planning allowance</th><th>Who pays</th></tr><tr><td>Domain</td><td>$12–$25 per year</td><td>SDA</td></tr><tr><td>Application hosting</td><td>Approx. $25 per month</td><td>SDA</td></tr><tr><td>Managed PostgreSQL database</td><td>Approx. $19 per month for starter 1 GB tier</td><td>SDA</td></tr><tr><td>Backup/storage allowance</td><td>Approx. $10–$30 per month</td><td>SDA</td></tr><tr><td>Basic DNS, SSL and baseline DDoS protection</td><td>Free tier may be sufficient initially</td><td>SDA owns account</td></tr></table></div><p class="fine-print">These are indicative planning allowances, not supplier quotations or guaranteed prices. Actual costs depend on provider, traffic, storage, backup retention, capacity and taxes. They are separate from the USD 65,000 implementation price.</p>
      <h2>6. Delivery and payment milestones</h2><p>Estimated delivery: approximately <b>16–20 weeks</b> from contract signing, commencement payment, requirements confirmation and receipt of required SDA content and decisions. The detailed schedule will be confirmed at requirements sign-off.</p><div class="tablewrap"><table><tr><th>Milestone</th><th class="amount-col">Payment (USD)</th></tr>{% for label,amount in milestones %}<tr><td>{{label}}</td><td class="amount-col">$ {{amount}}</td></tr>{% endfor %}</table></div>
      <h2>7. Testing, acceptance and warranty</h2><ul><li>KETN Management will demonstrate the agreed Phase One functions in a test environment.</li><li>SDA will nominate representatives to review the system against a jointly agreed acceptance checklist.</li><li>Correction of reproducible defects in the delivered scope is included for 30 days after formal acceptance.</li><li>New features, changed workflows, integrations and enhancements are not defects and will be quoted separately.</li><li>SDA will appoint a system owner and IT administrator to oversee accounts, provider billing, user administration and routine operations after handover.</li></ul>
      <h2>8. Ownership and handover</h2><p>Upon full payment, KETN Management will deliver the agreed source code, database schema and project documentation and transfer the project intellectual-property rights created specifically for this engagement, subject to the final signed agreement. Third-party and open-source components remain subject to their own licences and terms.</p><p>The domain, hosting and database accounts will be registered in SDA's name. KETN Management will receive only the access needed to perform the contracted work. Optional post-handover maintenance and support can be arranged under a separate agreement.</p>
      <h2>9. Conditions</h2><ul><li>Quotation validity: 30 calendar days from 15 December 2026.</li><li>All amounts are in USD. Applicable taxes, duties and bank charges are excluded unless stated otherwise.</li><li>Work begins after written acceptance, contract signing and receipt of the commencement payment.</li><li>SDA will provide timely access to decision-makers, approved programme content, organisational structure, policies and any authorised data for migration.</li><li>The final feature list and acceptance checklist will be signed off before the main build begins.</li><li>Scope, schedule or third-party cost changes require written approval.</li></ul>
      <h2>10. Approval</h2><p>Acceptance confirms agreement to proceed with the Phase One scope and commercial conditions, subject to a formal development agreement.</p><div class="signature-grid"><div><b>For KETN Management</b><p>Name: __________________________</p><p>Signature: _______________________</p><p>Date: ___________________________</p></div><div><b>For SDA Zimbabwe</b><p>Name: __________________________</p><p>Signature: _______________________</p><p>Date: ___________________________</p></div></div>
      <div class="quotation-footer">KETN MANAGEMENT | SDA ADVENTURE HUB – PHASE ONE QUOTATION | CONFIDENTIAL</div>
    </article></section>""", quotation=quotation, price_items=price_items, milestones=milestones)


@app.route("/contact", methods=["GET","POST"])
def contact():
    if request.method == "POST":
        f = request.form
        c = db()
        c.execute("INSERT INTO inquiries(name,email,phone,service,message) VALUES(?,?,?,?,?)",
                  (f.get("name"),f.get("email"),f.get("phone"),f.get("service"),f.get("message")))
        c.commit(); c.close()
        flash("Thank you. Your inquiry has been received.", "success")
        return redirect("/contact")
    return page("Contact", """<section class="narrow"><h1>Let's create something great.</h1><p>Tell us what you need and our team will get back to you.</p><form method="post"><label>Your name<input name="name" required></label><label>Email<input name="email" type="email" required></label><label>Phone / WhatsApp<input name="phone"></label><label>Service<select name="service"><option>General enquiry</option>{% for s in services %}<option>{{s.name}}</option>{% endfor %}</select></label><label>Project details<textarea name="message" rows="5" required></textarea></label><button class="btn">Send inquiry</button></form></section>""",
                services=rows("SELECT name FROM services WHERE active=1"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        f = request.form
        pw = f.get("password", "")
        if len(pw) < 10:
            flash("Use a password with at least 10 characters.", "error")
        else:
            c = None
            try:
                c = db()
                c.execute(
                    "INSERT INTO users(name,email,password,role) VALUES(?,?,?,'client')",
                    (f.get("name", "").strip(), f.get("email", "").strip().lower(), password_hash(pw))
                )
                c.commit()
                flash("Account created. Please sign in.", "success")
                return redirect("/login")
            except sqlite3.IntegrityError:
                if c:
                    c.rollback()
                flash("That email address is already registered.", "error")
            except sqlite3.OperationalError:
                if c:
                    c.rollback()
                app.logger.exception("Client registration failed because the database was busy")
                flash("The registration service is temporarily busy. Please try again.", "error")
            finally:
                if c:
                    c.close()
    return page("Create account", """<section class="narrow"><h1>Create your client account</h1><form method="post"><label>Full name<input name="name" required></label><label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" minlength="10" required></label><button class="btn">Create account</button></form></section>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u=rows("SELECT * FROM users WHERE email=?", (request.form.get("email","").strip().lower(),))
        if u and password_check(request.form.get("password",""),u[0]["password"]):
            session.clear()
            session.update(uid=u[0]["id"],name=u[0]["name"],role=u[0]["role"])
            return redirect("/dashboard")
        flash("Invalid email or password.", "error")
    return page("Login", """<section class="narrow"><h1>Welcome back</h1><form method="post"><label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" required></label><button class="btn">Sign in</button></form></section>""")

@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.get("/dashboard")
@require_login
def dashboard():
    if session["role"] == "admin":
        return redirect("/admin")
    uid=session["uid"]
    return page("Client portal", """<section><h1>Welcome, {{name}}</h1><p>Your projects, quotations, invoices and delivered files.</p><div class="grid">
    <article><h2>Projects</h2>{% for p in projects %}<p><b>{{p.title}}</b> · {{p.status}} · {{p.progress}}%</p>{% else %}<p>No projects assigned yet.</p>{% endfor %}</article>
    <article><h2>Quotes</h2>{% for q in quotes %}<p>{{q.title}} · KSh {{'{:,.2f}'.format(q.amount)}} · {{q.status}}</p>{% else %}<p>No quotations yet.</p>{% endfor %}</article>
    <article><h2>Invoices</h2>{% for i in invoices %}<p>{{i.title}} · KSh {{'{:,.2f}'.format(i.amount)}} · {{i.status}}</p>{% else %}<p>No invoices yet.</p>{% endfor %}</article>
    <article><h2>Files</h2>{% for f in files %}<p><a href="/files/{{f.id}}">{{f.original}}</a> — {{f.description}}</p>{% else %}<p>No delivered files yet.</p>{% endfor %}</article></div></section>""",
    name=session["name"], projects=rows("SELECT * FROM projects WHERE client_id=?",(uid,)),
    quotes=rows("SELECT * FROM quotes WHERE client_id=?",(uid,)),
    invoices=rows("SELECT * FROM invoices WHERE client_id=?",(uid,)),
    files=rows("SELECT * FROM files WHERE client_id=?",(uid,)))

@app.get("/admin")
@require_admin
def admin_home():
    stats=[("Clients",rows("SELECT count(*) n FROM users WHERE role='client'")[0]["n"]),
           ("Projects",rows("SELECT count(*) n FROM projects")[0]["n"]),
           ("New inquiries",rows("SELECT count(*) n FROM inquiries WHERE status='New'")[0]["n"]),
           ("Unpaid invoices",rows("SELECT count(*) n FROM invoices WHERE status='Unpaid'")[0]["n"])]
    links=[("Clients","/admin/clients"),("Projects","/admin/projects"),("Quotes","/admin/quotes"),
           ("Invoices","/admin/invoices"),("Inquiries","/admin/inquiries"),("Services","/admin/services"),
           ("Portfolio","/admin/portfolio"),("Files","/admin/files"),("Company settings","/admin/settings")]
    return page("Admin dashboard", """<section><h1>Management dashboard</h1><div class="stats">{% for label,n in stats %}<article><small>{{label}}</small><h2>{{n}}</h2></article>{% endfor %}</div><div class="grid">{% for label,path in links %}<article><h2>{{label}}</h2><a href="{{path}}">Manage {{label.lower()}} →</a></article>{% endfor %}</div><p>Signed in as {{me.name}}</p></section>""",stats=stats,links=links)

@app.get("/admin/clients")
@require_admin
def admin_clients():
    return page("Clients", """<section><h1>Clients</h1><form method="post" action="/admin/clients/add"><input name="name" placeholder="Name" required><input name="email" type="email" placeholder="Email" required><input name="password" type="password" placeholder="Temporary password (10+ chars)" required><button class="btn">Add client</button></form><div class="tablewrap"><table><tr><th>Name</th><th>Email</th><th>Created</th></tr>{% for r in clients %}<tr><td>{{r.name}}</td><td>{{r.email}}</td><td>{{r.created}}</td></tr>{% else %}<tr><td colspan="3">No clients yet.</td></tr>{% endfor %}</table></div><p><a href="/admin">← Dashboard</a></p></section>""",clients=rows("SELECT name,email,created FROM users WHERE role='client' ORDER BY id DESC"))

@app.post("/admin/clients/add")
@require_admin
def add_client():
    f=request.form; pw=f.get("password","")
    if len(pw)<10:
        flash("Temporary password must be at least 10 characters.","error")
    else:
        try:
            c=db(); c.execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'client')",
                              (f.get("name"),f.get("email","").lower(),password_hash(pw))); c.commit(); c.close()
            flash("Client account created.","success")
        except sqlite3.IntegrityError:
            flash("That email is already registered.","error")
    return redirect("/admin/clients")

@app.route("/admin/projects", methods=["GET","POST"])
@require_admin
def admin_projects():
    clients=rows("SELECT id,name FROM users WHERE role='client' ORDER BY name")
    if request.method=="POST":
        f=request.form; c=db()
        c.execute("INSERT INTO projects(client_id,title,service,description,due_date) VALUES(?,?,?,?,?)",
                  (f.get("client_id") or None,f.get("title"),f.get("service"),f.get("description"),f.get("due_date") or None))
        c.commit(); c.close(); flash("Project created.","success")
        return redirect("/admin/projects")
    return page("Projects", """<section><h1>Projects</h1><form method="post"><select name="client_id"><option value="">Unassigned client</option>{% for c in clients %}<option value="{{c.id}}">{{c.name}}</option>{% endfor %}</select><input name="title" placeholder="Project title" required><input name="service" placeholder="Service"><input name="description" placeholder="Description"><input name="due_date" type="date"><button class="btn">Create project</button></form><div class="tablewrap"><table><tr><th>Project</th><th>Client</th><th>Status</th><th>Progress</th><th>Due</th><th>Update</th></tr>{% for p in projects %}<tr><td>{{p.title}}</td><td>{{p.client or 'Unassigned'}}</td><td>{{p.status}}</td><td>{{p.progress}}%</td><td>{{p.due_date or ''}}</td><td><form method="post" action="/admin/projects/{{p.id}}/update"><select name="status">{% for s in ['Planning','In Progress','Review','Completed','On Hold'] %}<option {% if p.status==s %}selected{% endif %}>{{s}}</option>{% endfor %}</select><input name="progress" type="number" min="0" max="100" value="{{p.progress}}"><button>Save</button></form></td></tr>{% else %}<tr><td colspan="6">No projects yet.</td></tr>{% endfor %}</table></div></section>""",
    clients=clients,projects=rows("SELECT p.*,u.name client FROM projects p LEFT JOIN users u ON p.client_id=u.id ORDER BY p.id DESC"))

@app.post("/admin/projects/<int:pid>/update")
@require_admin
def update_project(pid):
    f=request.form
    try: progress=max(0,min(100,int(f.get("progress",0))))
    except ValueError: progress=0
    c=db(); c.execute("UPDATE projects SET status=?,progress=? WHERE id=?",(f.get("status"),progress,pid)); c.commit(); c.close()
    return redirect("/admin/projects")

@app.route("/admin/quotes",methods=["GET","POST"])
@require_admin
def admin_quotes():
    clients = rows("SELECT id,name FROM users WHERE role='client' ORDER BY name")
    if request.method == "POST":
        f = request.form
        c = db()
        c.execute(
            "INSERT INTO quotes(client_id,title,amount,currency,reference,client_name,status,notes) VALUES(?,?,?,?,?,?,?,?)",
            (f.get("client_id") or None, f.get("title"), float(f.get("amount", 0)),
             f.get("currency", "USD"), f.get("reference") or None,
             f.get("client_name") or None, f.get("status", "Draft"), f.get("notes"))
        )
        c.commit()
        c.close()
        flash("Quotation created.", "success")
        return redirect("/admin/quotes")
    data = rows("""SELECT q.*, COALESCE(u.name, q.client_name, 'Unassigned') AS client
                   FROM quotes q LEFT JOIN users u ON q.client_id=u.id ORDER BY q.id DESC""")
    return page("Quotes", """<section><h1>Quotations</h1>
    <p>Create quotations in USD, KES, ZWL or EUR. A client portal account can be linked later if needed.</p>
    <form method="post">
    <select name="client_id"><option value="">No portal account linked yet</option>{% for c in clients %}<option value="{{c.id}}">{{c.name}}</option>{% endfor %}</select>
    <input name="client_name" placeholder="Customer / organisation name">
    <input name="reference" placeholder="Quotation reference (optional)">
    <input name="title" placeholder="Quote title" required>
    <div class="grid quote-form-grid"><select name="currency"><option>USD</option><option>KES</option><option>ZWL</option><option>EUR</option></select><input name="amount" type="number" min="0" step=".01" placeholder="Amount" required></div>
    <select name="status"><option>Draft</option><option>Sent</option><option>Accepted</option><option>Declined</option></select>
    <textarea name="notes" rows="4" placeholder="Scope, deliverables, payment milestones and conditions"></textarea>
    <button class="btn">Create quote</button></form>
    <div class="tablewrap"><table><tr><th>Reference</th><th>Client</th><th>Title</th><th>Amount</th><th>Status</th><th>View</th></tr>
    {% for r in data %}<tr><td>{{r.reference or '—'}}</td><td>{{r.client}}</td><td>{{r.title}}</td><td>{{r.currency or 'KES'}} {{'{:,.2f}'.format(r.amount)}}</td><td>{{r.status}}</td><td>{% if r.reference == 'KETN/SDA/2026/001' %}<a class="text-link" href="/quotation/sda-phase-one">Open ↗</a>{% else %}—{% endif %}</td></tr>{% else %}<tr><td colspan="6">No quotations yet.</td></tr>{% endfor %}</table></div></section>""",
    clients=clients, data=data)


@app.route("/admin/invoices",methods=["GET","POST"])
@require_admin
def admin_invoices():
    clients=rows("SELECT id,name FROM users WHERE role='client'")
    if request.method=="POST":
        f=request.form; c=db()
        c.execute("INSERT INTO invoices(client_id,title,amount,status,due_date,notes) VALUES(?,?,?,?,?,?)",
                  (f.get("client_id"),f.get("title"),float(f.get("amount",0)),f.get("status","Unpaid"),f.get("due_date") or None,f.get("notes")))
        c.commit(); c.close(); return redirect("/admin/invoices")
    return page("Invoices", """<section><h1>Invoices</h1><form method="post"><select name="client_id" required>{% for c in clients %}<option value="{{c.id}}">{{c.name}}</option>{% endfor %}</select><input name="title" placeholder="Invoice title" required><input name="amount" type="number" min="0" step=".01" placeholder="Amount KSh" required><select name="status"><option>Unpaid</option><option>Paid</option><option>Overdue</option></select><input name="due_date" type="date"><input name="notes" placeholder="Notes"><button class="btn">Create invoice</button></form><div class="tablewrap"><table><tr><th>Client</th><th>Title</th><th>Amount KSh</th><th>Status</th><th>Due</th></tr>{% for r in data %}<tr><td>{{r.client}}</td><td>{{r.title}}</td><td>{{'{:,.2f}'.format(r.amount)}}</td><td>{{r.status}}</td><td>{{r.due_date}}</td></tr>{% endfor %}</table></div></section>""",
    clients=clients,data=rows("SELECT i.*,u.name client FROM invoices i LEFT JOIN users u ON i.client_id=u.id ORDER BY i.id DESC"))

@app.route("/admin/inquiries",methods=["GET","POST"])
@require_admin
def admin_inquiries():
    if request.method=="POST":
        c=db(); c.execute("UPDATE inquiries SET status=? WHERE id=?",(request.form.get("status"),request.form.get("id"))); c.commit(); c.close()
        return redirect("/admin/inquiries")
    return page("Inquiries", """<section><h1>Customer inquiries</h1><div class="tablewrap"><table><tr><th>Name</th><th>Contact</th><th>Service</th><th>Message</th><th>Status</th><th>Update</th></tr>{% for r in data %}<tr><td>{{r.name}}</td><td>{{r.email}}<br>{{r.phone}}</td><td>{{r.service}}</td><td>{{r.message}}</td><td>{{r.status}}</td><td><form method="post"><input type="hidden" name="id" value="{{r.id}}"><select name="status">{% for s in ['New','Contacted','In Progress','Closed'] %}<option {% if r.status==s %}selected{% endif %}>{{s}}</option>{% endfor %}</select><button>Save</button></form></td></tr>{% else %}<tr><td colspan="6">No inquiries yet.</td></tr>{% endfor %}</table></div></section>""",data=rows("SELECT * FROM inquiries ORDER BY id DESC"))

@app.route("/admin/services",methods=["GET","POST"])
@require_admin
def admin_services():
    if request.method=="POST":
        f=request.form; c=db()
        c.execute("INSERT INTO services(name,category,description,price) VALUES(?,?,?,?)",
                  (f.get("name"),f.get("category"),f.get("description"),float(f.get("price",0))))
        c.commit(); c.close(); return redirect("/admin/services")
    return page("Services", """<section><h1>Services</h1><form method="post"><input name="name" placeholder="Service name" required><input name="category" placeholder="Category"><input name="description" placeholder="Description"><input name="price" type="number" min="0" step=".01" placeholder="Starting price"><button class="btn">Add service</button></form><div class="grid">{% for s in services %}<article><h3>{{s.name}}</h3><p>{{s.description}}</p><b>KSh {{s.price}}</b><p>Status: {{'Active' if s.active else 'Hidden'}}</p><form method="post" action="/admin/services/{{s.id}}/toggle"><button>{{'Deactivate' if s.active else 'Activate'}}</button></form></article>{% endfor %}</div></section>""",services=rows("SELECT * FROM services ORDER BY id"))

@app.post("/admin/services/<int:sid>/toggle")
@require_admin
def service_toggle(sid):
    c=db(); c.execute("UPDATE services SET active=1-active WHERE id=?",(sid,)); c.commit(); c.close()
    return redirect("/admin/services")

@app.route("/admin/portfolio",methods=["GET","POST"])
@require_admin
def admin_portfolio():
    if request.method=="POST":
        f=request.form; upload=request.files.get("image"); image=""
        if upload and upload.filename:
            ext=upload.filename.rsplit(".",1)[-1].lower()
            if ext not in ALLOWED:
                flash("Unsupported image file type.","error"); return redirect("/admin/portfolio")
            image=secrets.token_hex(12)+"."+ext
            upload.save(os.path.join(UPLOADS,image))
        c=db(); c.execute("INSERT INTO portfolio(title,category,description,image) VALUES(?,?,?,?)",
                          (f.get("title"),f.get("category"),f.get("description"),image)); c.commit(); c.close()
        return redirect("/admin/portfolio")
    return page("Portfolio", """<section><h1>Portfolio manager</h1><form method="post" enctype="multipart/form-data"><input name="title" placeholder="Project title" required><input name="category" placeholder="Category"><input name="description" placeholder="Description"><input type="file" name="image"><button class="btn">Add portfolio item</button></form><div class="grid">{% for w in works %}<article>{% if w.image %}<img src="/uploads/{{w.image}}">{% endif %}<h3>{{w.title}}</h3><p>{{w.category}}</p><form method="post" action="/admin/portfolio/{{w.id}}/delete"><button>Delete</button></form></article>{% endfor %}</div></section>""",works=rows("SELECT * FROM portfolio ORDER BY id DESC"))

@app.post("/admin/portfolio/<int:wid>/delete")
@require_admin
def portfolio_delete(wid):
    c=db(); item=c.execute("SELECT image FROM portfolio WHERE id=?",(wid,)).fetchone()
    c.execute("DELETE FROM portfolio WHERE id=?",(wid,)); c.commit(); c.close()
    if item and item["image"]:
        try: os.remove(os.path.join(UPLOADS,item["image"]))
        except OSError: pass
    return redirect("/admin/portfolio")

@app.route("/admin/files",methods=["GET","POST"])
@require_admin
def admin_files():
    if request.method=="POST":
        f=request.files.get("file"); client_id=request.form.get("client_id"); project_id=request.form.get("project_id") or None
        if not f or not f.filename or f.filename.rsplit(".",1)[-1].lower() not in ALLOWED:
            flash("File type not allowed.","error"); return redirect("/admin/files")
        original=secure_filename(f.filename)
        filename=secrets.token_hex(12)+"_"+original
        f.save(os.path.join(UPLOADS,filename))
        c=db(); c.execute("INSERT INTO files(client_id,project_id,filename,original,description) VALUES(?,?,?,?,?)",
                          (client_id,project_id,filename,original,request.form.get("description"))); c.commit(); c.close()
        flash("File uploaded to client portal.","success")
        return redirect("/admin/files")
    return page("Client files", """<section><h1>Client file delivery</h1><form method="post" enctype="multipart/form-data"><select name="client_id" required>{% for c in clients %}<option value="{{c.id}}">{{c.name}}</option>{% endfor %}</select><select name="project_id"><option value="">No project</option>{% for p in projects %}<option value="{{p.id}}">{{p.title}}</option>{% endfor %}</select><input name="description" placeholder="Description"><input type="file" name="file" required><button class="btn">Upload and deliver</button></form><div class="tablewrap"><table><tr><th>Client</th><th>File</th><th>Description</th></tr>{% for f in files %}<tr><td>{{f.client}}</td><td>{{f.original}}</td><td>{{f.description}}</td></tr>{% endfor %}</table></div></section>""",
    clients=rows("SELECT id,name FROM users WHERE role='client'"),projects=rows("SELECT id,title FROM projects"),
    files=rows("SELECT f.*,u.name client FROM files f LEFT JOIN users u ON f.client_id=u.id ORDER BY f.id DESC"))

@app.get("/files/<int:fid>")
@require_login
def file_download(fid):
    f=rows("SELECT * FROM files WHERE id=?",(fid,))
    if not f or (session.get("role")!="admin" and f[0]["client_id"]!=session["uid"]):
        abort(404)
    return send_from_directory(UPLOADS,f[0]["filename"],as_attachment=True,download_name=f[0]["original"])

@app.route("/admin/settings",methods=["GET","POST"])
@require_admin
def admin_settings():
    if request.method=="POST":
        c=db()
        for key in ("company_name","tagline","phone","email","whatsapp","address"):
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,request.form.get(key,"")))
        c.commit(); c.close(); flash("Company settings saved.","success")
    settings={r["key"]:r["value"] for r in rows("SELECT * FROM settings")}
    return page("Company settings", """<section class="narrow"><h1>Company settings</h1><form method="post">{% for key in keys %}<label>{{key.replace('_',' ').title()}}<input name="{{key}}" value="{{settings.get(key,'')}}"></label>{% endfor %}<button class="btn">Save settings</button></form></section>""",
                keys=["company_name","tagline","phone","email","whatsapp","address"],settings=settings)

@app.errorhandler(404)
def not_found(error):
    return page("Not found","<section><h1>Page not found</h1><a href='/'>Return home</a></section>"),404

@app.errorhandler(403)
def forbidden(error):
    return page("Access denied","<section><h1>Access denied</h1><p>You do not have permission to view this page.</p></section>"),403
