# ADR 0008: segredo de client guardado como SHA-256, com rotação em período de graça

- **Status:** aceita
- **Data:** 2026-11-04
- **Emenda:** a [ADR 0007](0007-perfil-oauth.md), no armazenamento do segredo de client, que ela previa como hash argon2id.

## Contexto

Clients confidenciais se autenticam no `/token` com um segredo (`client_secret_basic` ou `client_secret_post`, ADR 0007). O authenticator precisa decidir como gerar, guardar e trocar esse segredo.

A ADR 0007 previa o mesmo hash das senhas de usuário, argon2id. Ao detalhar a stack 3 do roadmap, dois problemas apareceram:

- **O hash lento não protege nada a mais.** O argon2id existe para senhas escolhidas por pessoas, que têm pouca entropia e caem em ataques de dicionário. O segredo de client é gerado pelo servidor com 256 bits aleatórios: mesmo com o banco vazado, adivinhá-lo por força bruta é inviável com qualquer hash.
- **O custo cai no lugar errado.** Cada `client_credentials` pagaria 19 MiB de memória e ocuparia uma vaga do limite de hashes simultâneos que protege o servidor. Uma rajada de chamadas máquina a máquina deixaria os logins de usuários na fila.

A rotação também precisa de regra. Trocar o segredo na hora derruba o app que usa o client até ele receber o segredo novo.

## Opções avaliadas

| | argon2id (ADR 0007) | SHA-256 | HMAC-SHA-256 com chave do servidor |
|---|---|---|---|
| Protege segredo de 256 bits vazado | sim | sim | sim |
| Custo por `/token` | 19 MiB e dezenas de ms | microssegundos | microssegundos |
| Disputa vaga com login de usuário | sim | não | não |
| Configuração nova | não | não | chave obrigatória, que precisa de rotação |

- **argon2id:** paga o custo de proteger senhas fracas para um segredo que não é fraco.
- **SHA-256:** suficiente para segredos de alta entropia, e é a prática comum para tokens e chaves de API gerados pelo servidor.
- **HMAC:** protege também contra quem vaza o banco mas não a chave. Com 256 bits de entropia isso não muda o resultado, e soma uma chave a guardar e trocar.

## Decisão

- **Geração:** 32 bytes de `crypto/rand`, em base64url sem padding. O segredo aparece **uma única vez**, na resposta da criação ou da rotação, e nunca mais pode ser lido.
- **Armazenamento:** só o SHA-256 do segredo. A comparação é em tempo constante.
- **Rotação com período de graça:**
  - rotacionar gera um segredo novo, e o anterior continua valendo por um período de graça, de 24 horas por padrão, configurável na requisição até 7 dias;
  - um client tem no máximo dois segredos válidos, o atual e o anterior. Uma rotação nova encerra o período do anterior a ela;
  - no `/token`, qualquer um dos dois autentica.
- **Senhas de usuário continuam com argon2id**, como na ADR 0007.

## Consequências

- A autenticação de client fica barata e não interfere nos logins.
- O segredo não depende de configuração nova, mas perder o banco para um atacante ainda exige rotacionar todos os segredos, como com qualquer hash.
- Durante o período de graça há dois segredos válidos. Um segredo vazado continua útil por até 7 dias depois da rotação, a não ser que o período seja zero.
- Se um dia o authenticator aceitar segredos escolhidos por pessoas, eles voltam a precisar de hash lento, e esta ADR deve ser revista.
