# Backend Cloudflare

O Worker fornece autenticação por PIN, sessões e tickets na base D1. As mensagens privadas enviadas ao número WhatsApp Business são verificadas pela assinatura da Meta, classificadas com Workers AI e guardadas como tickets. Mensagens de grupos e mensagens sem texto são ignoradas; não há respostas automáticas ao WhatsApp.

## Publicação do Worker

1. Crie uma base D1 chamada `manutecaofc`.
2. No repositório, configure `CLOUDFLARE_API_TOKEN` como secret e `CLOUDFLARE_ACCOUNT_ID` e `CLOUDFLARE_D1_DATABASE_ID` como variáveis de Actions.
3. Configure no Worker, em **Settings → Variables and Secrets**:
   - Secret `WHATSAPP_VERIFY_TOKEN`: um valor aleatório que também será introduzido na configuração de webhook da Meta.
   - Secret `META_APP_SECRET`: o App Secret da aplicação Meta.
   - Variable `WHATSAPP_PHONE_NUMBER_ID`: o ID do número WhatsApp Business ligado à Cloud API (não é o número de telefone).
4. Execute **Actions → Deploy Cloudflare Worker → Run workflow**. O deploy aplica `schema.sql`, instala o binding Workers AI e publica o Worker.
5. Se os seis utilizadores ainda não existirem, defina temporariamente o secret `BOOTSTRAP_TOKEN`, abra `/setup` no endereço do Worker e crie os PINs. Remova `BOOTSTRAP_TOKEN` após a configuração.

## Configuração do webhook Meta

Na configuração de Webhooks da aplicação Meta, escolha o objeto WhatsApp Business Account e subscreva o campo `messages`. Use:

- **Callback URL:** `https://manutencaofc-api.mario-m-martins-20.workers.dev/webhooks/whatsapp`
- **Verify token:** o valor de `WHATSAPP_VERIFY_TOKEN`

A Meta envia mensagens recebidas para esse endpoint. O Worker confirma a assinatura `X-Hub-Signature-256` com `META_APP_SECRET`, processa apenas o `phone_number_id` configurado e deduplica cada mensagem pelo ID Meta. O nome de perfil WhatsApp é usado como identificação do restaurante. Mensagens que contenham apenas imagem, áudio ou outros conteúdos sem texto são ignoradas.

## Aplicação

O frontend usa a sessão autenticada para ler e atualizar tickets na D1, incluindo os tickets criados a partir do WhatsApp. Os pedidos manuais também são classificados com Workers AI. A lista é atualizada a cada 30 segundos. A integração não envia respostas ou notificações pelo WhatsApp.

O deploy remove intencionalmente a tabela antiga `whatsapp_messages`. O frontend também remove os grupos e mensagens simulados do armazenamento local do navegador na próxima visita.
