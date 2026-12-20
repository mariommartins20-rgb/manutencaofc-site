# Backend Cloudflare

Este Worker prepara a receção de mensagens do WhatsApp Cloud API e guarda-as na D1. A API de leitura exige sessão autenticada; a configuração inicial cria os seis utilizadores com palavras-passe individuais (mínimo de 12 caracteres).

## Preparação

1. Crie uma base D1 chamada `manutecaofc` no painel Cloudflare e aplique `schema.sql`.
2. No repositório GitHub, adicione o secret `CLOUDFLARE_API_TOKEN` e as variáveis `CLOUDFLARE_ACCOUNT_ID` e `CLOUDFLARE_D1_DATABASE_ID`.
3. Execute **Actions → Deploy Cloudflare Worker → Run workflow**.
4. No Worker criado, configure os secrets `BOOTSTRAP_TOKEN`, `WHATSAPP_VERIFY_TOKEN` e `META_APP_SECRET`.
5. Faça o primeiro provisionamento de utilizadores com `POST /api/bootstrap`, usando `BOOTSTRAP_TOKEN` como bearer token e uma palavra-passe própria para cada utilizador listado no código.
6. Configure na Meta o callback `https://<worker>.workers.dev/webhooks/whatsapp` e a mesma `WHATSAPP_VERIFY_TOKEN`.

O callback valida `X-Hub-Signature-256` com `META_APP_SECRET`; mensagens duplicadas são ignoradas. O webhook só guarda eventos que incluam um identificador de grupo. A estrutura do evento e o acesso à Groups API devem ser confirmados na conta Meta antes de ligar um grupo real. Imagens são registadas pelo ID de mídia, mas o download privado das imagens ainda não está implementado.

As mensagens são lidas por `GET /api/messages` com bearer token de sessão. O frontend do GitHub Pages ainda precisa ser ligado a este endpoint para exibir as mensagens reais.
