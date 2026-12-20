# Backend Cloudflare

Este Worker fornece autenticação por PIN de quatro dígitos, gestão de sessões e acesso à base D1. A entrada de pedidos é manual na aplicação; não há integração com WhatsApp.

## Publicação

1. Crie uma base D1 chamada `manutecaofc`.
2. No repositório, configure `CLOUDFLARE_API_TOKEN` como secret e `CLOUDFLARE_ACCOUNT_ID` e `CLOUDFLARE_D1_DATABASE_ID` como variáveis de Actions.
3. Execute **Actions → Deploy Cloudflare Worker → Run workflow**.
4. Configure o secret temporário `BOOTSTRAP_TOKEN` no Worker e abra `/setup` para criar os seis PINs.
5. Depois da criação dos utilizadores, remova `BOOTSTRAP_TOKEN`.

O deploy remove intencionalmente a tabela antiga `whatsapp_messages`, eliminando as mensagens que tinham sido guardadas. O frontend também remove os grupos e mensagens simulados do armazenamento local do navegador na próxima visita.
