"""
GraveStudio — Flask app
Sait s admin-panel'yu, OAuth (Google + Discord) i email/parol.
"""
import os
import json
from datetime import datetime
from functools import wraps
from urllib.parse import urlencode

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    abort, jsonify, session, send_from_directory
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user, login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from authlib.integrations.flask_client import OAuth

load_dotenv()

# ---------------------------------------------------------------------------
# App / DB
# ---------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = (
    "sqlite:///" + os.path.join(BASE_DIR, "instance", "gravestudio.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)

# OAuth dev: razreshaem http callback
if os.getenv("FLASK_DEBUG") == "1":
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "auth_page"

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    name = db.Column(db.String(255))
    avatar_url = db.Column(db.String(500))
    password_hash = db.Column(db.String(255))  # nullable for OAuth users
    provider = db.Column(db.String(50), default="email")  # email|google|discord
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def check_password(self, pw):
        return self.password_hash and check_password_hash(self.password_hash, pw)


class Setting(db.Model):
    """key -> value (JSON-string). Universal store for site config."""
    key = db.Column(db.String(100), primary_key=True)
    value = db.Column(db.Text)


class Service(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    price = db.Column(db.String(100))
    description = db.Column(db.Text)
    order = db.Column(db.Integer, default=0)


class Review(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    author = db.Column(db.String(200))
    text = db.Column(db.Text, nullable=False)
    rating = db.Column(db.Integer, default=5)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class NewsItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    body = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Partner(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    url = db.Column(db.String(500))
    logo_url = db.Column(db.String(500))


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------
DEFAULT_SETTINGS = {
    "brand_name": "GraveStudio",
    "brand_tagline": "Премиум-услуги для вашего сервера",
    "brand_logo": "",
    "hero_title": "GraveStudio",
    "hero_subtitle": "Профессиональная разработка, поддержка и кастомизация. Discord — наш дом.",
    "hero_cta_text": "Связаться",
    "about_text": (
        "GraveStudio — команда, которая делает проекты под ключ: от идеи до запуска. "
        "Мы работаем чисто, в срок и с гарантией."
    ),
    "background_color": "#0b0b12",
    "accent_color": "#7c3aed",
    "link_discord": "https://discord.gg/",
    "link_telegram": "https://t.me/officialGraveStudio",
    "link_funpay": "https://funpay.com/users/17053232/",
    "link_support": "https://t.me/GraveStudioSupport",
    "maintenance": "0",  # "1" = вкл
    "maintenance_text": "Сайт на технических работах. Скоро вернёмся.",
    }


@app.context_processor
def inject_helpers():
    return {"now_year": lambda: datetime.utcnow().year}


def get_setting(key, default=None):
    row = Setting.query.get(key)
    if row is None:
        return DEFAULT_SETTINGS.get(key, default)
    return row.value


def set_setting(key, value):
    row = Setting.query.get(key)
    if row is None:
        row = Setting(key=key, value=value)
        db.session.add(row)
    else:
        row.value = value


@app.context_processor
def inject_globals():
    """Делает settings + links доступными во всех шаблонах."""
    def s(k):
        return get_setting(k, "")
    return {
        "S": s,
        "site_links": {
            "discord": s("link_discord"),
            "telegram": s("link_telegram"),
            "funpay": s("link_funpay"),
            "support": s("link_support"),
        },
        "brand_name": s("brand_name"),
        "brand_tagline": s("brand_tagline"),
        "brand_logo": s("brand_logo"),
        "accent_color": s("accent_color") or "#7c3aed",
        "background_color": s("background_color") or "#0b0b12",
        "current_user": current_user,
    }


# ---------------------------------------------------------------------------
# Login manager
# ---------------------------------------------------------------------------
@login_manager.user_loader
def load_user(uid):
    return User.query.get(int(uid))


def admin_required(f):
    @wraps(f)
    def w(*a, **kw):
        if not current_user.is_authenticated:
            return redirect(url_for("auth_page", next=request.path))
        if not current_user.is_admin:
            return render_template("no_access.html"), 403
        return f(*a, **kw)
    return w


# ---------------------------------------------------------------------------
# Maintenance gate
# ---------------------------------------------------------------------------
@app.before_request
def maintenance_gate():
    if request.endpoint in (None, "static"):
        return
    # whitelist
    allowed = {
        "auth_page", "logout", "login_email", "register_email",
        "oauth_login", "oauth_callback", "static",
    }
    if request.endpoint and (
        request.endpoint in allowed
        or request.endpoint.startswith("admin_")
    ):
        return
    if get_setting("maintenance", "0") == "1":
        if current_user.is_authenticated and current_user.is_admin:
            return  # админам можно
        return render_template(
            "maintenance.html",
            text=get_setting("maintenance_text", ""),
        ), 503


# ---------------------------------------------------------------------------
# OAuth (Authlib)
# ---------------------------------------------------------------------------
oauth = OAuth(app)

if os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"):
    oauth.register(
        name="google",
        client_id=os.getenv("GOOGLE_CLIENT_ID"),
        client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )

if os.getenv("DISCORD_CLIENT_ID") and os.getenv("DISCORD_CLIENT_SECRET"):
    oauth.register(
        name="discord",
        client_id=os.getenv("DISCORD_CLIENT_ID"),
        client_secret=os.getenv("DISCORD_CLIENT_SECRET"),
        access_token_url="https://discord.com/api/oauth2/token",
        authorize_url="https://discord.com/api/oauth2/authorize",
        api_base_url="https://discord.com/api/",
        client_kwargs={"scope": "identify email"},
    )


def has_provider(name):
    return name in oauth._clients


@app.context_processor
def inject_providers():
    return {
        "providers": {
            "google": has_provider("google"),
            "discord": has_provider("discord"),
        }
    }


def _redirect_uri(provider):
    base = os.getenv("OAUTH_REDIRECT_BASE", "").rstrip("/")
    path = url_for("oauth_callback", provider=provider)
    if base:
        return base + path
    return request.url_root.rstrip("/") + path


def _finalize_login(email, name, avatar, provider):
    email = (email or "").lower().strip()
    if not email:
        flash("Не удалось получить email от провайдера.", "error")
        return redirect(url_for("auth_page"))

    user = User.query.filter_by(email=email).first()
    is_first = User.query.count() == 0
    seed_admins = {
        e.strip().lower()
        for e in os.getenv("ADMIN_EMAILS", "").split(",")
        if e.strip()
    }

    if not user:
        user = User(email=email, name=name or email.split("@")[0],
                    avatar_url=avatar or "", provider=provider)
        db.session.add(user)

    if is_first or email in seed_admins:
        user.is_admin = True
    if name and not user.name:
        user.name = name
    if avatar:
        user.avatar_url = avatar
    user.provider = provider
    db.session.commit()

    login_user(user, remember=True)
    flash(f"Добро пожаловать, {user.name or user.email}!", "ok")
    nxt = session.pop("post_login_next", None) or url_for("index")
    return redirect(nxt)


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    services = Service.query.order_by(Service.order, Service.id).all()
    reviews = Review.query.order_by(Review.created_at.desc()).limit(6).all()
    news = NewsItem.query.order_by(NewsItem.created_at.desc()).limit(3).all()
    partners = Partner.query.order_by(Partner.id).all()
    return render_template("index.html", services=services, reviews=reviews,
                           news=news, partners=partners)


@app.route("/about")
def about():
    return render_template("about.html", about_text=get_setting("about_text", ""))


@app.route("/partners")
def partners_page():
    partners = Partner.query.order_by(Partner.id).all()
    return render_template("partners.html", partners=partners)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@app.route("/auth", methods=["GET"])
def auth_page():
    nxt = request.args.get("next")
    if nxt:
        session["post_login_next"] = nxt
    return render_template("auth.html")


@app.route("/auth/login", methods=["POST"])
def login_email():
    email = (request.form.get("email") or "").lower().strip()
    pw = request.form.get("password") or ""
    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(pw):
        flash("Неверный email или пароль.", "error")
        return redirect(url_for("auth_page"))
    login_user(user, remember=True)
    return redirect(session.pop("post_login_next", None) or url_for("index"))


@app.route("/auth/register", methods=["POST"])
def register_email():
    email = (request.form.get("email") or "").lower().strip()
    pw = request.form.get("password") or ""
    name = (request.form.get("name") or "").strip() or email.split("@")[0]
    if not email or len(pw) < 6:
        flash("Email и пароль (от 6 символов) обязательны.", "error")
        return redirect(url_for("auth_page"))
    if User.query.filter_by(email=email).first():
        flash("Пользователь с таким email уже есть.", "error")
        return redirect(url_for("auth_page"))

    seed_admins = {e.strip().lower() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()}
    is_first = User.query.count() == 0

    user = User(
        email=email,
        name=name,
        password_hash=generate_password_hash(pw),
        provider="email",
        is_admin=(is_first or email in seed_admins),
    )
    db.session.add(user)
    db.session.commit()
    login_user(user, remember=True)
    flash("Аккаунт создан.", "ok")
    return redirect(session.pop("post_login_next", None) or url_for("index"))


@app.route("/auth/<provider>")
def oauth_login(provider):
    if not has_provider(provider):
        flash(f"Провайдер {provider} не настроен (нет ключей в .env).", "error")
        return redirect(url_for("auth_page"))
    client = oauth.create_client(provider)
    return client.authorize_redirect(_redirect_uri(provider))


@app.route("/auth/<provider>/callback")
def oauth_callback(provider):
    if not has_provider(provider):
        return redirect(url_for("auth_page"))
    client = oauth.create_client(provider)
    token = client.authorize_access_token()

    if provider == "google":
        info = token.get("userinfo") or client.userinfo()
        return _finalize_login(
            email=info.get("email"),
            name=info.get("name"),
            avatar=info.get("picture"),
            provider="google",
        )

    if provider == "discord":
        resp = client.get("users/@me")
        info = resp.json()
        avatar = None
        if info.get("avatar"):
            avatar = f"https://cdn.discordapp.com/avatars/{info['id']}/{info['avatar']}.png"
        return _finalize_login(
            email=info.get("email"),
            name=info.get("global_name") or info.get("username"),
            avatar=avatar,
            provider="discord",
        )

    return redirect(url_for("index"))


@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Admin panel
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_home():
    return render_template(
        "admin/dashboard.html",
        stats={
            "users": User.query.count(),
            "services": Service.query.count(),
            "reviews": Review.query.count(),
            "news": NewsItem.query.count(),
            "partners": Partner.query.count(),
        },
    )


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    keys = [
        "brand_name", "brand_tagline", "brand_logo",
        "hero_title", "hero_subtitle", "hero_cta_text",
        "about_text", "background_color", "accent_color",
        "link_discord", "link_telegram", "link_funpay", "link_support",
        "maintenance_text",
    ]
    if request.method == "POST":
        for k in keys:
            set_setting(k, request.form.get(k, "").strip())
        set_setting("maintenance", "1" if request.form.get("maintenance") else "0")
        db.session.commit()
        flash("Настройки сохранены.", "ok")
        return redirect(url_for("admin_settings"))

    values = {k: get_setting(k, "") for k in keys}
    values["maintenance"] = get_setting("maintenance", "0") == "1"
    return render_template("admin/settings.html", values=values)


# --- services ---
@app.route("/admin/services", methods=["GET", "POST"])
@admin_required
def admin_services():
    if request.method == "POST":
        s = Service(
            title=request.form["title"],
            price=request.form.get("price", ""),
            description=request.form.get("description", ""),
            order=int(request.form.get("order") or 0),
        )
        db.session.add(s)
        db.session.commit()
        flash("Услуга добавлена.", "ok")
        return redirect(url_for("admin_services"))
    items = Service.query.order_by(Service.order, Service.id).all()
    return render_template("admin/services.html", items=items)


@app.route("/admin/services/<int:sid>/update", methods=["POST"])
@admin_required
def admin_services_update(sid):
    s = Service.query.get_or_404(sid)
    s.title = request.form["title"]
    s.price = request.form.get("price", "")
    s.description = request.form.get("description", "")
    s.order = int(request.form.get("order") or 0)
    db.session.commit()
    flash("Сохранено.", "ok")
    return redirect(url_for("admin_services"))


@app.route("/admin/services/<int:sid>/delete", methods=["POST"])
@admin_required
def admin_services_delete(sid):
    db.session.delete(Service.query.get_or_404(sid))
    db.session.commit()
    return redirect(url_for("admin_services"))


# --- reviews ---
@app.route("/admin/reviews", methods=["GET", "POST"])
@admin_required
def admin_reviews():
    if request.method == "POST":
        db.session.add(Review(
            author=request.form.get("author", ""),
            text=request.form["text"],
            rating=int(request.form.get("rating") or 5),
        ))
        db.session.commit()
        return redirect(url_for("admin_reviews"))
    items = Review.query.order_by(Review.created_at.desc()).all()
    return render_template("admin/reviews.html", items=items)


@app.route("/admin/reviews/<int:rid>/delete", methods=["POST"])
@admin_required
def admin_reviews_delete(rid):
    db.session.delete(Review.query.get_or_404(rid))
    db.session.commit()
    return redirect(url_for("admin_reviews"))


# --- news ---
@app.route("/admin/news", methods=["GET", "POST"])
@admin_required
def admin_news():
    if request.method == "POST":
        db.session.add(NewsItem(
            title=request.form["title"],
            body=request.form.get("body", ""),
        ))
        db.session.commit()
        return redirect(url_for("admin_news"))
    items = NewsItem.query.order_by(NewsItem.created_at.desc()).all()
    return render_template("admin/news.html", items=items)


@app.route("/admin/news/<int:nid>/delete", methods=["POST"])
@admin_required
def admin_news_delete(nid):
    db.session.delete(NewsItem.query.get_or_404(nid))
    db.session.commit()
    return redirect(url_for("admin_news"))


# --- partners ---
@app.route("/admin/partners", methods=["GET", "POST"])
@admin_required
def admin_partners():
    if request.method == "POST":
        db.session.add(Partner(
            name=request.form["name"],
            url=request.form.get("url", ""),
            logo_url=request.form.get("logo_url", ""),
        ))
        db.session.commit()
        return redirect(url_for("admin_partners"))
    items = Partner.query.order_by(Partner.id).all()
    return render_template("admin/partners.html", items=items)


@app.route("/admin/partners/<int:pid>/delete", methods=["POST"])
@admin_required
def admin_partners_delete(pid):
    db.session.delete(Partner.query.get_or_404(pid))
    db.session.commit()
    return redirect(url_for("admin_partners"))


# --- admins ---
@app.route("/admin/admins", methods=["GET", "POST"])
@admin_required
def admin_admins():
    if request.method == "POST":
        email = (request.form.get("email") or "").lower().strip()
        action = request.form.get("action", "grant")
        u = User.query.filter_by(email=email).first()
        if not u:
            # создаём «пустого» пользователя — войдёт через OAuth и сразу будет админом
            u = User(email=email, name=email.split("@")[0], provider="pending")
            db.session.add(u)
        u.is_admin = (action == "grant")
        db.session.commit()
        flash(f"{'Назначен' if u.is_admin else 'Снят'} админ: {email}", "ok")
        return redirect(url_for("admin_admins"))
    users = User.query.order_by(User.is_admin.desc(), User.created_at.desc()).all()
    return render_template("admin/admins.html", users=users)


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
def seed():
    with app.app_context():
        db.create_all()

        # defaults
        for k, v in DEFAULT_SETTINGS.items():
            if Setting.query.get(k) is None:
                db.session.add(Setting(key=k, value=v))

        if Service.query.count() == 0:
            for i, (t, p, d) in enumerate([
                ("RW Default", "от 500₽", "Стандартный пакет настройки сервера."),
                ("RW Full", "от 1500₽", "Полная сборка с плагинами и кастомом."),
                ("RW Business", "от 5000₽", "Бизнес-пакет: поддержка 24/7, индивидуальные решения."),
            ]):
                db.session.add(Service(title=t, price=p, description=d, order=i))

        if Partner.query.count() == 0:
            db.session.add(Partner(
                name="FunPay",
                url="https://funpay.com/users/17053232/",
                logo_url="",
            ))

        db.session.commit()


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    seed()
    app.run(host="0.0.0.0", port=5000, debug=os.getenv("FLASK_DEBUG") == "1")
else:
    seed()
