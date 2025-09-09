# Sealcrypt

**Sealcrypt** é um utilitário _client-side_ (HTML/CSS/JS puros) para criptografar e descriptografar textos usando **AES-GCM 256** com chave derivada via **PBKDF2/SHA-256** (por padrão, 250k iterações) através da **Web Crypto API**. Nenhum dado sai do seu navegador.

## ✨ Novidades (v2)
- **Auto (detecção)**: identifica automaticamente se a entrada é texto ou JSON do Sealcrypt e executa a ação correta.
- **Medidor de força da senha**: análise leve (tamanho + variedade + padrões), com estimativa de tempo de quebra.
- **Wipe de memória**: limpeza agressiva (best-effort) de buffers/áreas de texto, útil ao compartilhar tela.
- **How it works**: seção visual pronta para prints no LinkedIn.

## Recursos
- **Criptografia autenticada**: AES-GCM (256 bits) com IV aleatório (96 bits).
- **Derivação de chave**: PBKDF2/SHA-256 com sal aleatório (128 bits) e iterações configuráveis (100k–1M).
- **Formato portável**: JSON contendo versão, parâmetros de KDF, IV e ciphertext (base64-url).
- **Zero-knowledge**: tudo roda localmente, sem servidores.
- **UX**: copiar/colar, importar/baixar `.seal`, gerador de senha forte, medidor de força.

## Como usar
1. Digite seu texto em **Entrada** (ou cole o pacote JSON para abrir).
2. Defina uma **senha** robusta (recomendado: passphrase 12+).
3. Use **✨ Auto** (ou clique **Criptografar/Descriptografar**).
4. Copie/baixe o resultado com os botões abaixo da **Saída**.

## Notas de segurança
- A segurança real depende de **senha forte e única**.
- O pacote JSON inclui `salt`, `iv` e `iterations` (necessários para derivar a chave), mas **nunca a senha**.
- **PBKDF2** é amplamente suportado no navegador via Web Crypto; para Argon2id seria necessário WASM de terceiros.
- O botão **Wipe** realiza uma limpeza **best-effort**; como strings em JS são imutáveis e o GC é não-determinístico, trate como medida complementar.

## Desenvolvimento
Sem dependências. Basta abrir `index.html` no navegador.

## Licença
MIT — veja `LICENSE`.
