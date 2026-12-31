# Legal Tracker — România

Aplicație web pentru evidența dosarelor, clienților, părților adverse, termenelor și acțiunilor următoare. Interfață în limba română, responsive, autentificare cu parolă și stocare persistentă în Cloudflare D1.

## Cerințe
- Cont Cloudflare (planul Workers Free este suficient pentru un început, în limitele curente ale planului).
- Node.js LTS și npm.
- GitHub repository conectat la Cloudflare (sau deploy local cu Wrangler).

## Configurare inițială

1. Instalează dependențele: `npm install`.
2. Creează baza D1: `npx wrangler d1 create legal-tracker-db`.
3. Copiază `database_id` returnat de comandă în `wrangler.jsonc`, în locul textului `REPLACE_WITH_D1_DATABASE_ID`.
4. Aplică schema: `npx wrangler d1 migrations apply legal-tracker-db --remote`.
5. Setează secretele Worker-ului:
   - `npx wrangler secret put ADMIN_PASSWORD` — alege o parolă puternică, unică.
   - `npx wrangler secret put AUTH_SECRET` — introdu o valoare aleatorie lungă (minimum 32 de caractere). Nu o publica în GitHub.
6. Publică: `npm run deploy`.

Pentru testare locală: `npm run dev`. Pentru baza locală, rulează `npm run db:migrate:local`.

## Funcționalități
- Autentificare și sesiune securizată, cookie HttpOnly/Secure/SameSite Strict (8 ore).
- Adăugare, editare, ștergere și căutare dosare.
- Evidență instanță, client, parte adversă, obiect, stare, termen, următoarea acțiune, link portal și note.
- Indicatori: total dosare, active, termene depășite și termene în următoarele 7 zile.
- Jurnal minimal de creare/actualizare.

## Limitări cunoscute ale versiunii 1.0
- Nu interoghează automat portal.just.ro și nu verifică automat modificările dosarelor.
- Nu trimite notificări prin e-mail/SMS/push.
- Are un singur cont administrator; nu include roluri pentru echipă.
- Nu include încă atașamente, export/import sau backup automat configurat.

Datele sunt păstrate în baza D1 asociată contului Cloudflare. Configurează backup-uri și protejează secretele înainte de a introduce date confidențiale ale clienților.


## Publicare automată prin GitHub Actions

La fiecare push pe `main`, workflow-ul `.github/workflows/deploy.yml` aplică migrațiile D1, configurează secretele aplicației și publică Worker-ul.

În GitHub, deschide **Settings → Secrets and variables → Actions → New repository secret** și adaugă următoarele patru secrete:

- `CLOUDFLARE_API_TOKEN`: token Cloudflare cu permisiuni Account / Workers Scripts:Edit și D1:Edit.
- `CLOUDFLARE_ACCOUNT_ID`: Account ID din pagina Overview a contului Cloudflare.
- `ADMIN_PASSWORD`: parola privată aleasă pentru autentificarea în Legal Tracker.
- `AUTH_SECRET`: un șir aleatoriu secret, de minimum 32 de caractere.

Nu publica aceste valori în cod, issues sau conversații. După adăugarea secretelor, mergi la **Actions → Deploy Legal Tracker → Run workflow** și rulează workflow-ul pe ramura `main`. Dacă toate etapele reușesc, adresa aplicației va fi afișată în logul pasului de deploy (domeniul `workers.dev`, dacă este activat pentru cont).
