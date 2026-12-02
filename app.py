from flask import Flask, abort, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import hmac
import os
import secrets
from flask_bcrypt import Bcrypt
from markupsafe import Markup, escape
from sqlalchemy import and_, or_
from sqlalchemy.orm import joinedload

app = Flask(__name__)
secret_key = os.environ.get('SECRET_KEY')
if not secret_key or len(secret_key.encode('utf-8')) < 32:
    raise RuntimeError('Définissez SECRET_KEY avec au moins 32 caractères aléatoires.')
app.config['SECRET_KEY'] = '93a9a3766983a4b1894d3a699f46639a431da9a7a8c9e75eb8eeac999eac0157'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///budget.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SESSION_COOKIE_SECURE', 'true').lower() == 'true'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72


def password_is_valid(password):
    return MIN_PASSWORD_LENGTH <= len(password) and len(password.encode('utf-8')) <= MAX_PASSWORD_BYTES


def get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)
    return session['csrf_token']


@app.context_processor
def inject_csrf_field():
    def csrf_field():
        return Markup(
            '<input type="hidden" name="csrf_token" value="{}">'.format(
                escape(get_csrf_token())
            )
        )
    return {'csrf_field': csrf_field}


@app.before_request
def protect_requests():
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        expected = session.get('csrf_token', '')
        supplied = request.form.get('csrf_token', '')
        if not expected or not hmac.compare_digest(expected, supplied):
            abort(400, description='Jeton CSRF invalide.')

    user_id = session.get('utilisateur_id')
    if user_id is not None:
        utilisateur = db.session.get(Utilisateur, user_id)
        if utilisateur is None:
            session.clear()
        else:
            session['est_admin'] = bool(utilisateur.est_admin)
            session['nom_utilisateur'] = utilisateur.nom


@app.after_request
def set_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com 'unsafe-inline'; "
        "font-src 'self' https://cdnjs.cloudflare.com data:; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    )
    return response

# Modèles
class Utilisateur(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(50), unique=True, nullable=False)
    mot_de_passe_hash = db.Column(db.String(100), nullable=False)
    est_admin = db.Column(db.Boolean, default=False)

    def set_password(self, password):
        if not password_is_valid(password):
            raise ValueError('Le mot de passe doit contenir au moins 12 caractères et ne pas dépasser 72 octets.')
        self.mot_de_passe_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.mot_de_passe_hash, password)

class Produit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(100), nullable=False)
    categorie = db.Column(db.String(50), nullable=False)  # 'PPN' ou 'KALY'

class Prix(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    produit_id = db.Column(db.Integer, db.ForeignKey('produit.id'), nullable=False)
    annee = db.Column(db.Integer, nullable=False)
    mois = db.Column(db.Integer, nullable=False)
    semaine = db.Column(db.Integer, nullable=False)
    prix = db.Column(db.Float, nullable=False)
    __table_args__ = (db.UniqueConstraint('produit_id', 'annee', 'mois', 'semaine', name='prix_unique'),)

class Achat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    utilisateur_id = db.Column(db.Integer, db.ForeignKey('utilisateur.id', ondelete='CASCADE'), nullable=False)
    produit_id = db.Column(db.Integer, db.ForeignKey('produit.id'), nullable=False)
    annee = db.Column(db.Integer, nullable=False)
    mois = db.Column(db.Integer, nullable=False)
    semaine = db.Column(db.Integer, nullable=False)
    quantite = db.Column(db.Float, nullable=False)
    produit = db.relationship('Produit', backref='achats', lazy=True)
    utilisateur = db.relationship('Utilisateur', backref='achats', lazy=True)

class Budget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    utilisateur_id = db.Column(db.Integer, db.ForeignKey('utilisateur.id', ondelete='CASCADE'), nullable=False)
    annee = db.Column(db.Integer, nullable=False)
    mois = db.Column(db.Integer, nullable=False)
    montant = db.Column(db.Float, nullable=False)
    __table_args__ = (db.UniqueConstraint('utilisateur_id', 'annee', 'mois', name='budget_unique'),)

class Don(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(100), nullable=False)
    montant = db.Column(db.Float, nullable=False)
    utilisateur_id = db.Column(db.Integer, db.ForeignKey('utilisateur.id', ondelete='CASCADE'), nullable=False)
    annee = db.Column(db.Integer, nullable=False)
    mois = db.Column(db.Integer, nullable=False)

class Autre(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(100), nullable=False)
    montant = db.Column(db.Float, nullable=False)
    utilisateur_id = db.Column(db.Integer, db.ForeignKey('utilisateur.id', ondelete='CASCADE'), nullable=False)
    annee = db.Column(db.Integer, nullable=False)
    mois = db.Column(db.Integer, nullable=False)

# Fonctions d'aide
def obtenir_nom_mois(mois):
    mois_noms = ['Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin', 'Juillet', 'Août', 'Septembre', 'Octobre', 'Novembre', 'Décembre']
    return mois_noms[mois - 1]

def get_price(produit_id, annee, mois, semaine):
    return get_prices([produit_id], annee, mois, semaine).get(produit_id, 0.0)


def get_prices(produit_ids, annee, mois, semaine):
    if not produit_ids:
        return {}
    prix_records = Prix.query.filter(
        Prix.produit_id.in_(produit_ids),
        Prix.prix > 0,
        Prix.mois.between(1, 12),
        Prix.semaine >= 1,
        or_(
            and_(
                Prix.annee == annee,
                Prix.mois == mois,
                Prix.semaine <= semaine,
            ),
            and_(
                or_(
                    Prix.annee < annee,
                    and_(Prix.annee == annee, Prix.mois < mois),
                ),
                Prix.semaine.between(1, 4),
            ),
        ),
        Prix.annee >= 2025,
    ).order_by(
        Prix.produit_id,
        Prix.annee.desc(),
        Prix.mois.desc(),
        Prix.semaine.desc(),
    ).all()
    prices = {}
    for record in prix_records:
        prices.setdefault(record.produit_id, record.prix)
    return prices

app.jinja_env.globals['obtenir_nom_mois'] = obtenir_nom_mois

# Routes
@app.route('/inscription', methods=['GET', 'POST'])
def inscription():
    if request.method == 'POST':
        nom = (request.form.get('nom') or '').strip()
        mot_de_passe = request.form.get('mot_de_passe') or ''
        if not nom or len(nom) > 50:
            flash('Champ manquant', 'danger')
            return render_template('inscription.html')
        if not password_is_valid(mot_de_passe):
            flash('Le mot de passe doit contenir au moins 12 caractères et ne pas dépasser 72 octets.', 'danger')
            return render_template('inscription.html')
        if Utilisateur.query.filter_by(nom=nom).first():
            flash('Nom d\'utilisateur déjà pris', 'danger')
            return render_template('inscription.html')
        nouveau_utilisateur = Utilisateur(nom=nom)
        nouveau_utilisateur.set_password(mot_de_passe)
        nouveau_utilisateur.est_admin = False
        db.session.add(nouveau_utilisateur)
        db.session.commit()
        flash('Inscription réussie. Veuillez vous connecter.', 'success')
        return redirect(url_for('connexion'))
    return render_template('inscription.html')

@app.route('/connexion', methods=['GET', 'POST'])
def connexion():
    if request.method == 'POST':
        nom = (request.form.get('nom') or '').strip()
        mot_de_passe = request.form.get('mot_de_passe') or ''
        if not nom or not mot_de_passe:
            flash('Champ manquant', 'danger')
            return render_template('connexion.html')
        if len(mot_de_passe.encode('utf-8')) > MAX_PASSWORD_BYTES:
            flash('Identifiants invalides ou mot de passe incorrect', 'danger')
            return render_template('connexion.html')
        utilisateur = Utilisateur.query.filter_by(nom=nom).first()
        if utilisateur and utilisateur.check_password(mot_de_passe):
            session.clear()
            session['utilisateur_id'] = utilisateur.id
            session['est_admin'] = utilisateur.est_admin
            session['nom_utilisateur'] = utilisateur.nom
            session.permanent = True
            flash('Connexion réussie!', 'success')
            return redirect(url_for('accueil'))
        flash('Identifiants invalides ou mot de passe incorrect', 'danger')
    return render_template('connexion.html')

@app.route('/deconnexion', methods=['POST'])
def deconnexion():
    session.clear()
    flash('Vous êtes déconnecté.', 'info')
    return redirect(url_for('connexion'))

@app.route('/')
def accueil():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    return render_template('accueil.html', nom_utilisateur=session.get('nom_utilisateur'))

@app.route('/ppn', methods=['GET', 'POST'])
def ppn():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annees = range(2025, datetime.now().year + 2)
    mois_liste = range(1, 13)
    semaines = range(1, 5)
    annee_selectionnee = int(request.form.get('annee', datetime.now().year)) if request.form.get('annee') else datetime.now().year
    mois_selectionne = int(request.form.get('mois', datetime.now().month)) if request.form.get('mois') else datetime.now().month
    semaine_selectionnee = int(request.form.get('semaine', 1)) if request.form.get('semaine') else 1
    search_query = request.form.get('search', '').lower()
    produits = Produit.query.filter_by(categorie='PPN').order_by(Produit.nom).all()
    if search_query:
        produits = [p for p in produits if search_query in p.nom.lower()]
        if not produits:
            flash('Produit non trouvé.', 'info')
    product_ids = [produit.id for produit in produits]
    prices = get_prices(product_ids, annee_selectionnee, mois_selectionne, semaine_selectionnee)
    prix_dict = {
        produit_id: {semaine_selectionnee: prices.get(produit_id, 0.0)}
        for produit_id in product_ids
    }
    achats = Achat.query.filter_by(
        utilisateur_id=session['utilisateur_id'],
        annee=annee_selectionnee,
        mois=mois_selectionne,
        semaine=semaine_selectionnee,
    ).filter(Achat.produit_id.in_(product_ids)).order_by(Achat.id).all() if product_ids else []
    achats_dict = {}
    for achat in achats:
        achats_dict.setdefault(achat.produit_id, achat)
    quantite_dict = {}
    messages = {}
    for produit in produits:
        quantite_dict[produit.id] = {}
        achat = achats_dict.get(produit.id)
        quantite = achat.quantite if achat else 0.0
        quantite_dict[produit.id][semaine_selectionnee] = quantite
        messages[produit.id] = ''
        if 'added_product_id' in session and session['added_product_id'] == produit.id:
            messages[produit.id] += 'Produit ajouté ! '
            session.pop('added_product_id')
        if 'updated_price_id' in session and session['updated_price_id'] == produit.id:
            messages[produit.id] += 'Prix mis à jour ! '
            session.pop('updated_price_id')
        if 'updated_achat_id' in session and session['updated_achat_id'] == produit.id:
            messages[produit.id] += 'Quantité ajoutée ! '
            session.pop('updated_achat_id')
    est_admin = session.get('est_admin', False)
    return render_template('ppn.html', annees=annees, mois=mois_liste, semaines=semaines, annee_selectionnee=annee_selectionnee, mois_selectionne=mois_selectionne,
                           semaine_selectionnee=semaine_selectionnee, nom_mois=obtenir_nom_mois(mois_selectionne), produits=produits, prix_dict=prix_dict, quantite_dict=quantite_dict, messages=messages, est_admin=est_admin, category='PPN', nom_utilisateur=session.get('nom_utilisateur'), search_query=search_query)

@app.route('/kaly', methods=['GET', 'POST'])
def kaly():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annees = range(2025, datetime.now().year + 2)
    mois_liste = range(1, 13)
    semaines = range(1, 5)
    annee_selectionnee = int(request.form.get('annee', datetime.now().year)) if request.form.get('annee') else datetime.now().year
    mois_selectionne = int(request.form.get('mois', datetime.now().month)) if request.form.get('mois') else datetime.now().month
    semaine_selectionnee = int(request.form.get('semaine', 1)) if request.form.get('semaine') else 1
    search_query = request.form.get('search', '').lower()
    produits = Produit.query.filter_by(categorie='KALY').order_by(Produit.nom).all()
    if search_query:
        produits = [p for p in produits if search_query in p.nom.lower()]
        if not produits:
            flash('Produit non trouvé.', 'info')
    product_ids = [produit.id for produit in produits]
    prices = get_prices(product_ids, annee_selectionnee, mois_selectionne, semaine_selectionnee)
    prix_dict = {
        produit_id: {semaine_selectionnee: prices.get(produit_id, 0.0)}
        for produit_id in product_ids
    }
    achats = Achat.query.filter_by(
        utilisateur_id=session['utilisateur_id'],
        annee=annee_selectionnee,
        mois=mois_selectionne,
        semaine=semaine_selectionnee,
    ).filter(Achat.produit_id.in_(product_ids)).order_by(Achat.id).all() if product_ids else []
    achats_dict = {}
    for achat in achats:
        achats_dict.setdefault(achat.produit_id, achat)
    quantite_dict = {}
    messages = {}
    for produit in produits:
        quantite_dict[produit.id] = {}
        achat = achats_dict.get(produit.id)
        quantite = achat.quantite if achat else 0.0
        quantite_dict[produit.id][semaine_selectionnee] = quantite
        messages[produit.id] = ''
        if 'added_product_id' in session and session['added_product_id'] == produit.id:
            messages[produit.id] += 'Produit ajouté ! '
            session.pop('added_product_id')
        if 'updated_price_id' in session and session['updated_price_id'] == produit.id:
            messages[produit.id] += 'Prix mis à jour ! '
            session.pop('updated_price_id')
        if 'updated_achat_id' in session and session['updated_achat_id'] == produit.id:
            messages[produit.id] += 'Quantité ajoutée ! '
            session.pop('updated_achat_id')
    est_admin = session.get('est_admin', False)
    return render_template('kaly.html', annees=annees, mois=mois_liste, semaines=semaines, annee_selectionnee=annee_selectionnee, mois_selectionne=mois_selectionne,
                           semaine_selectionnee=semaine_selectionnee, nom_mois=obtenir_nom_mois(mois_selectionne), produits=produits, prix_dict=prix_dict, quantite_dict=quantite_dict, messages=messages, est_admin=est_admin, category='KALY', nom_utilisateur=session.get('nom_utilisateur'), search_query=search_query)

@app.route('/add_product', methods=['POST'])
def add_product():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    if not session.get('est_admin'):
        abort(403)
    nom = request.form.get('nom')
    category = request.form.get('category')
    annee = int(request.form.get('annee'))
    mois = int(request.form.get('mois'))
    semaine = int(request.form.get('semaine', 1))
    if nom and category in ['PPN', 'KALY']:
        if not Produit.query.filter_by(nom=nom, categorie=category).first():
            new_product = Produit(nom=nom, categorie=category)
            db.session.add(new_product)
            db.session.commit()
            # Add default price for the selected week
            new_price = Prix(produit_id=new_product.id, annee=annee, mois=mois, semaine=semaine, prix=0.0)
            db.session.add(new_price)
            db.session.commit()
            session['added_product_id'] = new_product.id
    else:
        flash('Nom de produit manquant ou catégorie invalide', 'danger')
    if category == 'PPN':
        return redirect(url_for('ppn'))
    else:
        return redirect(url_for('kaly'))

@app.route('/mettre_a_jour_prix', methods=['POST'])
def mettre_a_jour_prix():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    if not session.get('est_admin'):
        abort(403)
    produit_id_str = request.form.get('produit_id')
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    semaine_str = request.form.get('semaine')
    prix_str = request.form.get('prix')
    if any(x is None for x in [produit_id_str, annee_str, mois_str, semaine_str, prix_str]):
        flash('Champ manquant', 'danger')
        return redirect(request.referrer or url_for('ppn'))
    try:
        produit_id = int(produit_id_str)
        annee = int(annee_str)
        mois = int(mois_str)
        semaine = int(semaine_str)
        prix = float(prix_str)
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(request.referrer or url_for('ppn'))
    existant = Prix.query.filter_by(produit_id=produit_id, annee=annee, mois=mois, semaine=semaine).first()
    if existant:
        existant.prix = prix
    else:
        nouveau_prix = Prix(produit_id=produit_id, annee=annee, mois=mois, semaine=semaine, prix=prix)
        db.session.add(nouveau_prix)
    # Propagate to next
    next_semaine = semaine + 1
    next_mois = mois
    next_annee = annee
    if next_semaine > 4:
        next_semaine = 1
        next_mois += 1
        if next_mois > 12:
            next_mois = 1
            next_annee += 1
    next_existant = Prix.query.filter_by(produit_id=produit_id, annee=next_annee, mois=next_mois, semaine=next_semaine).first()
    if next_existant:
        next_existant.prix = prix
    else:
        new_next = Prix(produit_id=produit_id, annee=next_annee, mois=next_mois, semaine=next_semaine, prix=prix)
        db.session.add(new_next)
    db.session.commit()
    session['updated_price_id'] = produit_id
    referrer = request.referrer
    if referrer and 'kaly' in referrer:
        return redirect(url_for('kaly'))
    if referrer and 'achats' in referrer:
        return redirect(url_for('achats'))
    return redirect(url_for('ppn'))

@app.route('/mettre_a_jour_achat', methods=['POST'])
def mettre_a_jour_achat():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    produit_id_str = request.form.get('produit_id')
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    semaine_str = request.form.get('semaine')
    quantite_str = request.form.get('quantite')
    if any(x is None for x in [produit_id_str, annee_str, mois_str, semaine_str, quantite_str]):
        flash('Champ manquant', 'danger')
        return redirect(request.referrer or url_for('achats'))
    try:
        produit_id = int(produit_id_str)
        annee = int(annee_str)
        mois = int(mois_str)
        semaine = int(semaine_str)
        quantite = float(quantite_str)
        if quantite <= 0:
            flash('La quantité doit être positive', 'danger')
            return redirect(request.referrer or url_for('ppn'))
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(request.referrer or url_for('achats'))
    existant = Achat.query.filter_by(utilisateur_id=session['utilisateur_id'], produit_id=produit_id, annee=annee, mois=mois, semaine=semaine).first()
    if existant:
        existant.quantite = quantite
    else:
        nouvel_achat = Achat(utilisateur_id=session['utilisateur_id'], produit_id=produit_id, annee=annee, mois=mois, semaine=semaine, quantite=quantite)
        db.session.add(nouvel_achat)
    db.session.commit()
    session['updated_achat_id'] = produit_id
    referrer = request.referrer
    if referrer:
        if 'ppn' in referrer:
            return redirect(url_for('ppn'))
        if 'kaly' in referrer:
            return redirect(url_for('kaly'))
    return redirect(url_for('achats'))

@app.route('/achats', methods=['GET', 'POST'])
def achats():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annees = range(2025, datetime.now().year + 2)
    mois_liste = range(1, 13)
    semaines = range(1, 5)
    annee_selectionnee = int(request.form.get('annee', datetime.now().year)) if request.form.get('annee') else datetime.now().year
    mois_selectionne = int(request.form.get('mois', datetime.now().month)) if request.form.get('mois') else datetime.now().month
    semaine_selectionnee = int(request.form.get('semaine', 1)) if request.form.get('semaine') else 1
    achats_ppn = Achat.query.filter_by(annee=annee_selectionnee, mois=mois_selectionne, semaine=semaine_selectionnee).join(Produit).options(joinedload(Achat.produit)).filter(Produit.categorie=='PPN').all()
    achats_kaly = Achat.query.filter_by(annee=annee_selectionnee, mois=mois_selectionne, semaine=semaine_selectionnee).join(Produit).options(joinedload(Achat.produit)).filter(Produit.categorie=='KALY').all()
    cat_totals = {'PPN': 0.0, 'KALY': 0.0}
    product_ids = {achat.produit_id for achat in achats_ppn + achats_kaly}
    prix_dict = get_prices(product_ids, annee_selectionnee, mois_selectionne, semaine_selectionnee)
    for achat in achats_ppn:
        prix = prix_dict.get(achat.produit_id, 0.0)
        cat_totals['PPN'] += achat.quantite * prix
    for achat in achats_kaly:
        prix = prix_dict.get(achat.produit_id, 0.0)
        cat_totals['KALY'] += achat.quantite * prix
    est_admin = session.get('est_admin', False)
    return render_template('achats.html', annees=annees, mois=mois_liste, semaines=semaines, annee_selectionnee=annee_selectionnee, mois_selectionne=mois_selectionne,
                           semaine_selectionnee=semaine_selectionnee, nom_mois=obtenir_nom_mois(mois_selectionne), achats_ppn=achats_ppn, achats_kaly=achats_kaly,
                           prix_dict=prix_dict, cat_totals=cat_totals, est_admin=est_admin, nom_utilisateur=session.get('nom_utilisateur'))

@app.route('/budget', methods=['GET', 'POST'])
def budget():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annees = range(2025, datetime.now().year + 2)
    mois_liste = range(1, 13)
    annee_selectionnee = int(request.form.get('annee', datetime.now().year)) if request.method == 'POST' else datetime.now().year
    mois_selectionne = int(request.form.get('mois', datetime.now().month)) if request.method == 'POST' else datetime.now().month
    utilisateurs = Utilisateur.query.filter_by(est_admin=False).all()
    budgets = {}
    depenses_utilisateurs = {}
    restes_utilisateurs = {}
    semaine_totals = {}
    prix_dict = {}
    all_produits = Produit.query.all()
    product_ids = [produit.id for produit in all_produits]
    for semaine in range(1, 5):
        prices = get_prices(product_ids, annee_selectionnee, mois_selectionne, semaine)
        semaine_totals[semaine] = 0.0
        for produit in all_produits:
            prix_dict.setdefault(produit.id, {})[semaine] = prices.get(produit.id, 0.0)

    user_ids = [utilisateur.id for utilisateur in utilisateurs]
    budget_rows = Budget.query.filter(
        Budget.utilisateur_id.in_(user_ids),
        Budget.annee == annee_selectionnee,
        Budget.mois == mois_selectionne,
    ).all() if user_ids else []
    budget_by_user = {budget_obj.utilisateur_id: budget_obj for budget_obj in budget_rows}
    achat_rows = Achat.query.filter(
        Achat.utilisateur_id.in_(user_ids),
        Achat.annee == annee_selectionnee,
        Achat.mois == mois_selectionne,
    ).order_by(Achat.id).all() if user_ids else []
    achats_by_key = {}
    for achat in achat_rows:
        key = (achat.utilisateur_id, achat.produit_id, achat.semaine)
        achats_by_key.setdefault(key, achat)

    for utilisateur in utilisateurs:
        budget_obj = budget_by_user.get(utilisateur.id)
        budgets[utilisateur.id] = budget_obj.montant if budget_obj else 0.0
        depense = 0.0
        for semaine in range(1, 5):
            for produit in all_produits:
                achat = achats_by_key.get((utilisateur.id, produit.id, semaine))
                if achat:
                    prix = prix_dict[produit.id][semaine]
                    depense += achat.quantite * prix
                    semaine_totals[semaine] += achat.quantite * prix
        depenses_utilisateurs[utilisateur.id] = depense
        restes_utilisateurs[utilisateur.id] = budgets[utilisateur.id] - depense
    budget_total = sum(budgets.values())
    depense_totale = sum(depenses_utilisateurs.values())
    reste_mois = budget_total - depense_totale
    dons = Don.query.filter_by(annee=annee_selectionnee, mois=mois_selectionne).all()
    total_dons = sum(d.montant for d in dons)
    autres = Autre.query.filter_by(annee=annee_selectionnee, mois=mois_selectionne).all()
    total_autres = sum(a.montant for a in autres)
    est_admin = session.get('est_admin', False)
    return render_template('budget.html', annees=annees, mois=mois_liste, annee_selectionnee=annee_selectionnee, mois_selectionne=mois_selectionne,
                           nom_mois=obtenir_nom_mois(mois_selectionne), utilisateurs=utilisateurs, budgets=budgets,
                           budget_total=budget_total, reste_mois=reste_mois,
                           dons=dons, total_dons=total_dons, autres=autres, total_autres=total_autres, semaine_totals=semaine_totals, nom_utilisateur=session.get('nom_utilisateur'), est_admin=est_admin)

@app.route('/add_don', methods=['POST'])
def add_don():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    nom = request.form.get('nom')
    montant_str = request.form.get('montant')
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    if any(x is None for x in [nom, montant_str, annee_str, mois_str]):
        flash('Champ manquant', 'danger')
        return redirect(url_for('budget'))
    try:
        montant = float(montant_str)
        annee = int(annee_str)
        mois = int(mois_str)
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(url_for('budget'))
    new_don = Don(nom=nom, montant=montant, utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois)
    db.session.add(new_don)
    db.session.commit()
    flash('Don ajouté avec succès!', 'success')
    return redirect(url_for('budget'))

@app.route('/mettre_a_jour_budget', methods=['POST'])
def mettre_a_jour_budget():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    montant_str = request.form.get('montant')
    if any(x is None for x in [annee_str, mois_str, montant_str]):
        flash('Champ manquant', 'danger')
        return redirect(url_for('budget'))
    try:
        annee = int(annee_str)
        mois = int(mois_str)
        montant = float(montant_str)
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(url_for('budget'))
    existant = Budget.query.filter_by(utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois).first()
    if existant:
        existant.montant = montant
    else:
        nouveau_budget = Budget(utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois, montant=montant)
        db.session.add(nouveau_budget)
    db.session.commit()
    flash('Budget mis à jour avec succès!', 'success')
    return redirect(url_for('budget'))

@app.route('/add_to_budget', methods=['POST'])
def add_to_budget():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    add_montant_str = request.form.get('add_montant')
    if any(x is None for x in [annee_str, mois_str, add_montant_str]):
        flash('Champ manquant', 'danger')
        return redirect(url_for('budget'))
    try:
        annee = int(annee_str)
        mois = int(mois_str)
        add_montant = float(add_montant_str)
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(url_for('budget'))
    existant = Budget.query.filter_by(utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois).first()
    if existant:
        existant.montant += add_montant
    else:
        nouveau_budget = Budget(utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois, montant=add_montant)
        db.session.add(nouveau_budget)
    db.session.commit()
    flash('Budget ajouté avec succès!', 'success')
    return redirect(url_for('budget'))

@app.route('/add_autre', methods=['POST'])
def add_autre():
    if 'utilisateur_id' not in session:
        return redirect(url_for('connexion'))
    nom = request.form.get('nom')
    montant_str = request.form.get('montant')
    annee_str = request.form.get('annee')
    mois_str = request.form.get('mois')
    if any(x is None for x in [nom, montant_str, annee_str, mois_str]):
        flash('Champ manquant', 'danger')
        return redirect(url_for('budget'))
    try:
        montant = float(montant_str)
        annee = int(annee_str)
        mois = int(mois_str)
    except ValueError:
        flash('Valeur invalide', 'danger')
        return redirect(url_for('budget'))
    new_autre = Autre(nom=nom, montant=montant, utilisateur_id=session['utilisateur_id'], annee=annee, mois=mois)
    db.session.add(new_autre)
    db.session.commit()
    flash('Autre ajouté avec succès!', 'success')
    return redirect(url_for('budget'))

@app.route('/supprimer_utilisateur/<int:user_id>', methods=['POST'])
def supprimer_utilisateur(user_id):
    if 'utilisateur_id' not in session or not session['est_admin']:
        flash('Accès non autorisé', 'danger')
        return redirect(url_for('accueil'))
    user = Utilisateur.query.get(user_id)
    if user:
        Achat.query.filter_by(utilisateur_id=user_id).delete()
        Budget.query.filter_by(utilisateur_id=user_id).delete()
        Don.query.filter_by(utilisateur_id=user_id).delete()
        Autre.query.filter_by(utilisateur_id=user_id).delete()
        db.session.delete(user)
        db.session.commit()
        flash('Utilisateur supprimé avec succès!', 'success')
    else:
        flash('Utilisateur non trouvé', 'danger')
    return redirect(url_for('budget'))

@app.route('/delete_achat/<int:achat_id>', methods=['POST'])
def delete_achat(achat_id):
    if 'utilisateur_id' not in session or not session['est_admin']:
        flash('Accès non autorisé', 'danger')
        return redirect(url_for('achats'))
    achat = Achat.query.get(achat_id)
    if achat:
        db.session.delete(achat)
        db.session.commit()
        flash('Achat supprimé avec succès!', 'success')
    else:
        flash('Achat non trouvé', 'danger')
    return redirect(url_for('achats'))

@app.route('/delete_don/<int:don_id>', methods=['POST'])
def delete_don(don_id):
    if 'utilisateur_id' not in session or not session['est_admin']:
        flash('Accès non autorisé', 'danger')
        return redirect(url_for('budget'))
    don = Don.query.get(don_id)
    if don:
        db.session.delete(don)
        db.session.commit()
        flash('Don supprimé avec succès!', 'success')
    else:
        flash('Don non trouvé', 'danger')
    return redirect(url_for('budget'))

@app.route('/delete_autre/<int:autre_id>', methods=['POST'])
def delete_autre(autre_id):
    if 'utilisateur_id' not in session or not session['est_admin']:
        flash('Accès non autorisé', 'danger')
        return redirect(url_for('budget'))
    autre = Autre.query.get(autre_id)
    if autre:
        db.session.delete(autre)
        db.session.commit()
        flash('Imprévu supprimé avec succès!', 'success')
    else:
        flash('Imprévu non trouvé', 'danger')
    return redirect(url_for('budget'))

@app.route('/reset_password/<int:user_id>', methods=['POST'])
def reset_password(user_id):
    if 'utilisateur_id' not in session or not session['est_admin']:
        flash('Accès non autorisé', 'danger')
        return redirect(url_for('budget'))
    new_password = request.form.get('new_password')
    if not password_is_valid(new_password or ''):
        flash('Le nouveau mot de passe doit contenir au moins 12 caractères et ne pas dépasser 72 octets.', 'danger')
        return redirect(url_for('budget'))
    user = Utilisateur.query.get(user_id)
    if user:
        user.set_password(new_password)
        db.session.commit()
        flash('Mot de passe réinitialisé avec succès!', 'success')
    else:
        flash('Utilisateur non trouvé', 'danger')
    return redirect(url_for('budget'))

# Initialiser la BD et les données d'exemple
def init_bd(seed_reference_data=True):
    admin = Utilisateur.query.filter_by(nom='admin').first()
    bootstrap_password = os.environ.get('INITIAL_ADMIN_PASSWORD', '')
    if admin and admin.est_admin and admin.check_password('admin'):
        if not password_is_valid(bootstrap_password):
            raise RuntimeError(
                'Le compte admin utilise encore son mot de passe par défaut. '
                'Définissez INITIAL_ADMIN_PASSWORD pour le remplacer.'
            )
        admin.set_password(bootstrap_password)
    if not Utilisateur.query.filter_by(est_admin=True).first():
        bootstrap_username = os.environ.get('INITIAL_ADMIN_USERNAME', 'admin').strip()
        if not bootstrap_username or len(bootstrap_username) > 50 or not password_is_valid(bootstrap_password):
            raise RuntimeError(
                'Créez un administrateur en définissant INITIAL_ADMIN_USERNAME '
                'et un INITIAL_ADMIN_PASSWORD de 12 caractères minimum.'
            )
        admin = Utilisateur.query.filter_by(nom=bootstrap_username).first()
        if admin is not None:
            raise RuntimeError(
                'INITIAL_ADMIN_USERNAME est déjà utilisé. Choisissez un nom libre.'
            )
        admin = Utilisateur(nom=bootstrap_username)
        admin.set_password(bootstrap_password)
        admin.est_admin = True
        db.session.add(admin)
    if seed_reference_data:
        produits_ppn = ['Atody', 'Charbon', 'Farine', 'Macaroni', 'Menaka', 'Mofo', 'Nickel', 'Nouille', 'Savony nosy', 'Savony vovoka', 'Sira', 'Siramamy', 'Vary makalioka', 'Vary mena']
        for nom in produits_ppn:
            if not Produit.query.filter_by(nom=nom, categorie='PPN').first():
                db.session.add(Produit(nom=nom, categorie='PPN'))
        produits_kaly = ['Ail', 'Anana', 'Carotte', 'Chou', 'Choux fleur', 'Citron', 'Courgette', 'Gingembre', 'Haricot vert', 'Oignon', 'Ovy fahandro', 'Ovy fanendy', 'Patsa', 'Poireau', 'Petit Pois', 'Salade', 'Sauce Tomate', 'Toto-kena', 'Trondro maina', 'Tsaramaso']
        for nom in produits_kaly:
            if not Produit.query.filter_by(nom=nom, categorie='KALY').first():
                db.session.add(Produit(nom=nom, categorie='KALY'))
        produits = Produit.query.all()
        for produit in produits:
            for semaine in range(1, 5):
                if not Prix.query.filter_by(produit_id=produit.id, annee=2025, mois=11, semaine=semaine).first():
                    db.session.add(Prix(produit_id=produit.id, annee=2025, mois=11, semaine=semaine, prix=1000))
    db.session.commit()


with app.app_context():
    db.create_all()
    has_reference_products = db.session.query(Produit.id).first() is not None
    init_bd(seed_reference_data=not has_reference_products)


if __name__ == '__main__':
    app.run(debug=False)