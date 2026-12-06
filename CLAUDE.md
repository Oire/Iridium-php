# CLAUDE.md - Iridium PHP

## Project Overview

Iridium is a security library for PHP providing authenticated encryption, password hashing, split token authentication, message and HTTP request authentication (MAC), and URL-safe Base64 encoding. It is a mature, production library (v3.3) with zero runtime dependencies. Package name: `oire/iridium`.

## Quick Reference

Local development uses Docker Compose (FrankenPHP + MariaDB).

```bash
# Build and start containers
docker compose build
docker compose up -d

# Install dependencies
docker compose exec php composer install

# Run tests
docker compose exec php vendor/bin/phpunit

# Static analysis (strictest level)
docker compose exec php vendor/bin/psalm

# Code style check
docker compose exec php vendor/bin/php-cs-fixer fix --diff --dry-run

# Code style fix
docker compose exec php vendor/bin/php-cs-fixer fix

# Stop containers
docker compose down
```

Always run all three checks before committing.

## Project Structure

```
src/
  Base64.php          # URL-safe Base64 encoding/decoding
  Crypt.php           # AES-256-GCM authenticated encryption (with legacy v1 AES-256-CTR + HMAC-SHA384 support)
  Mac.php             # HMAC-SHA256 under an HKDF-derived, per-context key
  Password.php        # Password hashing (Argon2id/Bcrypt wrapper)
  SplitToken.php      # Split token pattern for secure token auth
  Exception/          # Exception hierarchy (all extend IridiumException)
  Key/
    SharedKey.php     # 32-byte shared encryption key wrapper
    DerivedKeys.php   # Derived encryption + authentication keys via HKDF
    KeyRing.php       # Key ID -> SharedKey for rotation; an unfilled slot does not exist
  Request/
    CanonicalRequest.php            # The five-line string a request signature covers
    RequestSigner.php               # Client side: method + path + body -> SignedRequest
    RequestVerifier.php             # Server side: returns null or a RequestVerificationFailure
    RequestVerificationFailure.php  # Enum of refusal reasons, for the log only
    SignedRequest.php               # Readonly value object: keyId, timestamp, signature
  Storage/
    TokenStorageInterface.php          # Interface for token persistence backends
    ListableTokenStorageInterface.php  # Optional extension: listing, usage tracking, cutoff sweeps
    StoredToken.php                    # Readonly value object for one persisted token row
    PdoTokenStorage.php                # PDO (MySQL/MariaDB) implementation
    DoctrineDbalTokenStorage.php       # Doctrine DBAL implementation (dbal is a dev/suggest dep)
tests/
  *Test.php           # One test class per source module
  RequestSigningVectors.php  # Typed loader of the golden vectors
  fixtures/request-signing-vectors.json  # Byte-exact vectors, computed outside PHP, for other-language clients
```

## Coding Conventions

- **PHP 8.3+** required. Extensions: PDO, pdo_mysql, Mbstring, OpenSSL, Sodium.
- **`declare(strict_types=1);`** in every PHP file.
- **All classes are `final`** except base exception classes.
- **Namespace**: `Oire\Iridium\` (PSR-4 mapped to `src/`). Tests: `Oire\Iridium\Tests\`.
- **Readonly constructor promotion** for value objects.
- **Static factory methods** for object creation (e.g., `SharedKey::create()`, `SplitToken::fromString()`).
- **Static factory methods on exceptions** for descriptive construction (e.g., `InvalidTokenException::sqlError()`).
- Code style is enforced by `php-cs-fixer` using rules from the `oire/php-code-style` package.

## Formatting Rules

- LF line endings, UTF-8.
- 4-space indentation for PHP and XML; 2-space for YAML.
- Final newline on all files except Markdown.
- Trim trailing whitespace except in Markdown.

## Testing

- PHPUnit with test suite named "Iridium" (see `phpunit.xml.dist`).
- Tests use MariaDB via Docker Compose for `SplitToken` persistence tests.
- CI runs on PHP 8.3, 8.4, and 8.5 on Ubuntu via Docker.

## Static Analysis

- Psalm at **error level 1** (strictest) with `strictBinaryOperands`, `findUnusedCode`, and `findUnusedVariablesAndParams` enabled.
- Psalm PHPUnit plugin is active.
- Use `@psalm-suppress` inline annotations sparingly and only when justified (e.g., suppressing false-positive unused code on exception factory methods).

## CI Pipelines (GitHub Actions)

1. **run-tests.yml** - PHPUnit on PHP 8.3/8.4/8.5 via Docker Compose.
2. **psalm.yml** - Static analysis on PHP 8.3/8.4/8.5 via Docker Compose.
3. **php-cs-fixer.yml** - Code style check (dry-run) on PHP 8.3 via Docker Compose.

## Security Considerations

This is a cryptographic library. When making changes:

- Never weaken cryptographic parameters (key sizes, hash functions, algorithms).
- Preserve constant-time comparisons (`hash_equals()`). Never replace with `===`.
- Crypt v2 uses AES-256-GCM (AEAD). Legacy v1 (AES-256-CTR + HMAC-SHA384, encrypt-then-MAC) is preserved for backward-compatible decryption.
- Keep the split token pattern intact: selector (plaintext lookup) + verifier (hashed comparison).
- `SplitToken::fromString()` rejects expired and revoked tokens by default, and revocation is stored
  as an expiration at the time of revocation (since v3.3; a day earlier before). Do not weaken that
  back into an opt-in check: before v3.1 the default outcome was that a revoked token authenticated.
  Keep `isExpired()` and the storages' sweeps at `<=`, so a token is expired the second it is revoked.
- Key material is zeroed via `sodium_memzero()` in destructors. Do not make key properties `readonly`.
- Do not introduce timing side channels.
- **`Mac` never uses a `SharedKey` directly.** The MAC key is HKDF-SHA256(raw key, empty salt, 32 bytes, info `Iridium|Mac|V1|` + context), and the context is required. Both the info prefix and the canonical request string (`CanonicalRequest`) are a **wire contract with clients in other languages**, pinned by `tests/fixtures/request-signing-vectors.json`: changing either, or a vector, breaks every deployed client. A new scheme gets a new prefix (`V2`), never an edit in place. Regenerate vectors outside PHP, never from Iridium's own output.
- `KeyRing::fromPairs()` skips an unfilled slot. Never turn that into an empty key on the ring: a MAC under the empty key is forgeable by anyone.
- `RequestVerifier` checks the signature **before** the timestamp's age, so `StaleTimestamp` only ever describes a correctly signed request. Keep that order.
