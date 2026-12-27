<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use InvalidArgumentException;
use ReflectionMethod;
use ReflectionNamedType;
use Spatie\Activitylog\Support\ChangeDetector;
use stdClass;

/**
 * The secret floor of the audit log (threat A1 of the security checklist).
 *
 * A secret value never reaches the log, but the fact that it changed does:
 * its value becomes `[redacted]` and the key stays, so "the password changed"
 * or "two-factor was confirmed" is still recorded without the value itself.
 *
 * A value is secret when:
 * - the model that owns the attribute casts it as encrypted* or hashed;
 * - its name, normalised (lower case, no `_ - .` or whitespace), equals a
 *   floor name: the built-in list or `audit.sensitive_attributes`;
 * - its name contains a secret part (`password`, `token`, …) or a part from
 *   `audit.sensitive_parts`, unless the name or cast says the value is a
 *   moment, a flag or a count, which is not a secret itself.
 *
 * It covers every path Spatie can log: JSON paths (`settings->secret`),
 * relation paths (`owner.password`, checked on the related model through
 * relation methods typed as a Relation, never by calling another method),
 * and keys nested at any depth in a logged JSON value. A path that names a
 * relation, or goes through a segment that is not one, is not logged at all,
 * nor is any value that holds a model, because serialising it would expose
 * the related model's decrypted secrets.
 *
 * @internal
 */
final class SecretAttributeFloorService
{
    /** What a secret value is replaced with. */
    public const string REDACTED = '[redacted]';

    /** Recognisable credential formats in values under otherwise harmless keys. */
    private const string SECRET_VALUE_PATTERN = '~
        \bBearer\s+(?:[-a-z0-9._+/=]{16,}|[-a-z0-9._+/=]+(?=\s*\z))
        | \beyJ[-a-z0-9_]+\.(?:[-a-z0-9_]+\.|(?:[-a-z0-9_]*\.){3})[-a-z0-9_]+
        | \bwhsec_[a-z0-9+/=_-]+
        | -----BEGIN\ (?:[A-Z]+\ )*PRIVATE\ KEY-----
        | \b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@
    ~ix';

    /** @var list<string> normalised exact floor names */
    private readonly array $floorNames;

    /** @var list<string> normalised secret parts */
    private readonly array $secretParts;

    /**
     * @param  list<string>  $configuredAttributes  audit.sensitive_attributes
     * @param  list<string>  $configuredParts  audit.sensitive_parts
     */
    public function __construct(array $configuredAttributes, array $configuredParts = [])
    {
        $this->floorNames = array_map(self::normalise(...), [...self::builtInAttributes(), ...$configuredAttributes]);
        $this->secretParts = array_map(self::normalise(...), [...self::builtInSecretParts(), ...$configuredParts]);
    }

    /**
     * Parts of a name that make it secret wherever they appear. Short
     * abbreviations (`pass`, `pin`, `salt`) are exact names instead, or they
     * would match `passport`, `shipping` or `basalt`. A part is never a bare
     * `code` or `key`: those name too many ordinary fields.
     *
     * @return list<string>
     */
    public static function builtInSecretParts(): array
    {
        return [
            'password', 'secret', 'token', 'privatekey', 'apikey', 'twofactor', 'recoverycode', 'remember',
            'passphrase', 'passwd', 'credential', 'authorization', 'cookie', 'session', 'segreto',
            'passcode', 'totp', 'otpcode', 'verificationcode', 'securitycode', 'backupcode',
            'encryptionkey', 'accesskey', 'licensekey', 'licencekey', 'sshkey', 'hmackey',
            'codeverifier', 'clientassertion', 'cardnumber',
            'mfacode', '2facode', 'smscode', 'onetimecode', 'cardcvc', 'cardcvv', 'cvv2',
            'decryptionkey', 'webhooksigningkey',
        ];
    }

    /**
     * The exact names a product can add to but never remove: the config list
     * is merged with it, so an emptied config keeps these.
     *
     * @return list<string>
     */
    public static function builtInAttributes(): array
    {
        return [
            'password',
            'remember_token',
            'two_factor_secret',
            'two_factor_recovery_codes',
            'key_hash',
            'previous_key_hash',
            'secret',
            'token_hash',
            'private_key',
            'pwd',
            'pass',
            'otp',
            'pin',
            'cvv',
            'iban',
            'signing_key',
            'dsn',
            'cvc',
            'salt',
            // Exact names take precedence over the exceptions for metadata.
            'passcode',
            'otp_code',
            'totp',
            'totp_code',
            'verification_code',
            'security_code',
            'backup_code',
            'backup_codes',
            'two_factor_code',
            'recovery_code',
            'recovery_codes',
            'mfa_code',
            '2fa_code',
            'login_code',
            'sms_code',
            'one_time_code',
            'card_number',
            'card_cvc',
            'card_cvv',
            'cvv2',
            'decryption_key',
            'webhook_signing_key',
        ];
    }

    /**
     * Builds the floor from `audit.sensitive_attributes` and
     * `audit.sensitive_parts`. A value that is not a list of strings is a
     * misconfiguration of a security control, so it fails loudly instead of
     * logging with a partial floor.
     */
    public static function fromConfig(mixed $configuredAttributes, mixed $configuredParts = []): self
    {
        return new self(
            self::listOfNames($configuredAttributes, 'audit.sensitive_attributes must be a list of attribute names.'),
            self::listOfNames($configuredParts, 'audit.sensitive_parts must be a list of name parts.'),
        );
    }

    /** The floor of this application: `audit.sensitive_attributes` and `audit.sensitive_parts`. */
    public static function configured(): self
    {
        return self::fromConfig(config('audit.sensitive_attributes'), config('audit.sensitive_parts'));
    }

    /**
     * The paths Spatie may resolve at all: a path that names a relation, or
     * goes through a segment that is not a typed relation, would log a model
     * or call an unknown method, so it is dropped (fail closed).
     *
     * @param  array<mixed>  $attributePaths  what Spatie would log
     * @return list<string> the loggable paths, in their order
     */
    public function loggablePaths(Model $model, array $attributePaths): array
    {
        $loggablePaths = [];

        foreach ($attributePaths as $attributePath) {
            if (! is_string($attributePath)) {
                throw new InvalidArgumentException('An attribute to log must be named by a string.');
            }

            $owningModel = $this->owningModel($model, $attributePath);
            $column = explode('->', self::lastSegment($attributePath))[0];

            if ($owningModel !== null && ! $this->namesARelation($owningModel, $column)) {
                $loggablePaths[] = $attributePath;
            }
        }

        return $loggablePaths;
    }

    /**
     * Whether the value at this path must not appear in the log or in a
     * description.
     */
    public function isSecret(Model $model, string $attributePath): bool
    {
        $owningModel = $this->owningModel($model, $attributePath);

        if ($owningModel === null) {
            return true;
        }

        $jsonKeys = explode('->', self::lastSegment($attributePath));
        $column = array_shift($jsonKeys);
        $castType = self::castTypeOf($owningModel, $column);

        if (self::isSecretCast($castType) || $this->namesARelation($owningModel, $column)) {
            return true;
        }

        return $this->isFloorName($column, $castType) || $this->namesAFloorKey($jsonKeys);
    }

    /**
     * @param  list<string>  $keys
     */
    public function namesAFloorKey(array $keys, bool $shouldMatchNameParts = true): bool
    {
        foreach ($keys as $key) {
            if ($this->isFloorName($key, shouldMatchNameParts: $shouldMatchNameParts)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Spatie's resolved values without the values that hold a model (a
     * relation logged by name, `owner.owner`): their toArray() would carry
     * the related model's secrets, decrypted.
     *
     * @param  array<array-key, mixed>  $changes  attribute path => value
     * @return array<array-key, mixed>
     */
    public function withoutModels(array $changes): array
    {
        return array_filter($changes, fn (mixed $value): bool => ! self::holdsModels($value));
    }

    /**
     * The attribute_changes of a row, ready to store: every secret value, at
     * a logged path or at any depth inside a logged value, is `[redacted]`.
     *
     * @param  array<array-key, mixed>  $attributeChanges  `attributes` / `old` => path => value
     * @param  mixed  $subject  the model the paths belong to, when there is one
     * @return array<array-key, mixed>
     */
    public function redactChanges(array $attributeChanges, mixed $subject): array
    {
        $redactedChanges = [];

        foreach ($attributeChanges as $section => $valuesByPath) {
            $redactedChanges[$section] = is_array($valuesByPath)
                ? $this->redactChangePaths($valuesByPath, $subject)
                : $this->redactNestedKeys($valuesByPath);
        }

        return $redactedChanges;
    }

    /**
     * Apply the floor to the caller's metadata before server attribution is added.
     *
     * @param  array<array-key, mixed>  $properties
     * @return array<array-key, mixed>
     */
    public function redactProperties(array $properties): array
    {
        return $this->redactChangePaths($properties, null, shouldKeepScalarMetadata: true);
    }

    /**
     * Text that every engine can store: invalid UTF-8 becomes the replacement
     * character (U+FFFD), and a NUL byte is dropped so PostgreSQL cannot cut the value.
     */
    public static function storedText(string $value): string
    {
        $value = str_replace("\0", '', $value);

        if (mb_check_encoding($value, 'UTF-8')) {
            return $value;
        }

        // JSON_INVALID_UTF8_SUBSTITUTE always emits U+FFFD without mutating mb_substitute_character().
        /** @var string $sanitised */
        $sanitised = json_decode(
            json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR),
            true,
            flags: JSON_THROW_ON_ERROR,
        );

        return $sanitised;
    }

    /**
     * JSON columns are encoded as soon as they are set, so a value JSON cannot
     * hold must be replaced before Eloquent stores the attribute, or the event
     * is lost. INF and NAN (PHP reads the JSON number 1e999 as INF) become
     * text. Objects take their JSON form, in which PHP writes INF and NAN as 0.
     */
    public static function storedJsonValue(mixed $value): mixed
    {
        if ($value instanceof Collection) {
            $value = $value->all();
        }

        if ($value instanceof stdClass) {
            $value = (array) $value;
        }

        if (is_object($value)) {
            $value = json_decode((string) json_encode($value, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE), true, flags: JSON_THROW_ON_ERROR);
        }

        if (is_string($value)) {
            return self::storedText($value);
        }

        if (is_float($value) && ! is_finite($value)) {
            // PHP 8.5 warns when NAN is cast to a string.
            return var_export($value, true);
        }

        if (! is_array($value)) {
            return $value;
        }

        $storedValue = [];

        foreach ($value as $key => $nestedValue) {
            $storedKey = is_string($key) ? self::storedText($key) : $key;
            $storedValue[$storedKey] = self::storedJsonValue($nestedValue);
        }

        return $storedValue;
    }

    /** Detect a credential even when its surrounding key or text is harmless. */
    public static function hasSecretValue(mixed $value): bool
    {
        if (! is_string($value)) {
            return false;
        }

        if (preg_match(self::SECRET_VALUE_PATTERN, $value) === 1) {
            return true;
        }

        preg_match_all('~\bBasic\s+([a-z0-9+/]+={0,2})(?![a-z0-9+/=])~i', $value, $candidates);

        foreach ($candidates[1] as $candidate) {
            $decoded = base64_decode($candidate, strict: true);

            if ($decoded !== false && str_contains($decoded, ':')) {
                return true;
            }
        }

        return false;
    }

    /** Only recognised metadata names let a scalar bypass the name-part floor. */
    private function isPropertySecret(string $key, mixed $value, bool $shouldKeepScalarMetadata): bool
    {
        $path = str_replace('->', '.', $key);
        $keys = explode('.', $path);

        if ($shouldKeepScalarMetadata && self::isScalarMetadata(self::lastSegment($path), $value)) {
            // Metadata at the last segment cannot make a secret parent safe.
            $leaf = array_pop($keys);

            return $this->namesAFloorKey([implode('.', $keys), ...$keys])
                || $this->namesAFloorKey([$key, $leaf], shouldMatchNameParts: false);
        }

        return $this->namesAFloorKey([$key, ...$keys], $shouldKeepScalarMetadata || ! is_bool($value));
    }

    private static function isScalarMetadata(string $key, mixed $value): bool
    {
        $name = self::withNameBoundaries($key);

        return match (true) {
            is_int($value), is_float($value) => preg_match('/[\s_-](?:count|total|length|size|ttl|seconds|minutes|duration|attempts|version|expires[_-]in|id)\z/i', $name) === 1,
            is_bool($value) => $key === 'is_secret' || preg_match('/[\s_-](?:enabled|confirmed|revoked|present|sent|checked)\z/i', $name) === 1,
            $value === null => preg_match('/[\s_-]id\z/i', $name) === 1,
            default => false,
        };
    }

    /** Preserve explicit separators and recognise a boundary in a camelCase name. */
    private static function withNameBoundaries(string $name): string
    {
        return preg_replace('/(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/', '_', $name) ?? $name;
    }

    /**
     * @param  array<array-key, mixed>  $valuesByPath
     * @return array<array-key, mixed>
     */
    private function redactChangePaths(array $valuesByPath, mixed $subject, bool $shouldKeepScalarMetadata = false): array
    {
        $redactedSection = [];

        foreach ($valuesByPath as $attributePath => $value) {
            $isSecret = is_string($attributePath) && ($subject instanceof Model
                ? $this->isSecret($subject, $attributePath)
                : $this->isPropertySecret($attributePath, $value, $shouldKeepScalarMetadata));

            $redactedSection[$attributePath] = $isSecret ? self::REDACTED : $this->redactNestedKeys($value, $shouldKeepScalarMetadata);
        }

        return $redactedSection;
    }

    private function redactNestedKeys(mixed $value, bool $shouldKeepScalarMetadata = false): mixed
    {
        // Collections, array objects and value objects reach the log as their
        // JSON form, so they are redacted in that form.
        if (is_object($value) || is_string($value)) {
            $value = self::storedJsonValue($value);
        }

        if (! is_array($value)) {
            return self::hasSecretValue($value) ? self::REDACTED : $value;
        }

        $redactedValue = [];

        foreach ($value as $key => $nestedValue) {
            $redactedValue[$key] = is_string($key) && $this->isPropertySecret($key, $nestedValue, $shouldKeepScalarMetadata)
                ? self::REDACTED
                : $this->redactNestedKeys($nestedValue, $shouldKeepScalarMetadata);
        }

        return $redactedValue;
    }

    /**
     * A name is on the floor when, normalised, it equals a floor name, or when
     * it contains a secret part and is not the name of a moment, a flag or a
     * count (`two_factor_confirmed_at` records who enabled it, and its value
     * is a time, not a secret).
     */
    private function isFloorName(string $name, ?string $castType = null, bool $shouldMatchNameParts = true): bool
    {
        $normalisedName = self::normalise($name);

        if (in_array($normalisedName, $this->floorNames, true)) {
            return true;
        }

        if (! $shouldMatchNameParts || self::holdsNoSecret($name, $castType)) {
            return false;
        }

        if (preg_match('/\A(?:pin|otp|cvv|cvc|iban)(?:[\s_.-]|[0-9]+\z)|[\s_.-](?:pin|otp|cvv|cvc|iban)\z|\Apins\z/i', self::withNameBoundaries($name)) === 1) {
            return true;
        }

        foreach ($this->secretParts as $secretPart) {
            if (str_contains($normalisedName, $secretPart)) {
                return true;
            }
        }

        return false;
    }

    /** A name ending in `_at` / `_on` (`confirmedAt`), or a date, flag or number cast. */
    private static function holdsNoSecret(string $name, ?string $castType): bool
    {
        if (preg_match('/(_at|_on|At|On)\z/', $name) === 1) {
            return true;
        }

        return $castType !== null && in_array(explode(':', $castType)[0], [
            'date', 'datetime', 'immutable_date', 'immutable_datetime', 'timestamp', 'bool', 'boolean', 'int', 'integer',
        ], true);
    }

    /**
     * A name in the form every spelling of it shares: lower case, without
     * `_`, `-`, `.`, spaces, tabs and line breaks (`firstName`, `first-name`
     * and `first_name` are `firstname`). The anonymiser matches personal keys
     * the same way.
     */
    public static function normalise(string $name): string
    {
        return strtolower(str_replace(['_', '-', '.', ' ', "\t", "\n"], '', $name));
    }

    /**
     * @return list<string>
     */
    private static function listOfNames(mixed $configuredNames, string $message): array
    {
        if (! is_array($configuredNames)) {
            throw new InvalidArgumentException($message);
        }

        $names = [];

        foreach ($configuredNames as $configuredName) {
            // An empty part matches every name, so a blank explode() entry
            // would redact the whole log.
            if (! is_string($configuredName) || self::normalise($configuredName) === '') {
                throw new InvalidArgumentException($message);
            }

            $names[] = $configuredName;
        }

        return $names;
    }

    private static function lastSegment(string $attributePath): string
    {
        return Str::afterLast($attributePath, '.');
    }

    /**
     * The model that owns the last segment of a relation path, found through
     * relation methods without a query, or null when a segment is not a
     * typed relation.
     */
    private function owningModel(Model $model, string $attributePath): ?Model
    {
        $relationSegments = explode('.', $attributePath);
        array_pop($relationSegments);

        foreach ($relationSegments as $relationSegment) {
            $relationName = self::typedRelationMethod($model, $relationSegment);

            if ($relationName === null) {
                return null;
            }

            $relation = $model->{$relationName}();

            if (! $relation instanceof Relation) {
                return null;
            }

            $model = $relation->getRelated();
        }

        return $model;
    }

    /** The lower-cased cast of a column (case-insensitive lookup), or null. */
    private static function castTypeOf(Model $model, string $column): ?string
    {
        foreach ($model->getCasts() as $castColumn => $castType) {
            if (strtolower($castColumn) === strtolower($column)) {
                return strtolower($castType);
            }
        }

        return null;
    }

    private static function isSecretCast(?string $castType): bool
    {
        return $castType !== null && ($castType === 'hashed' || str_contains($castType, 'encrypt'));
    }

    private static function holdsModels(mixed $value): bool
    {
        if ($value instanceof Model) {
            return true;
        }

        if (! is_iterable($value)) {
            return false;
        }

        foreach ($value as $nestedValue) {
            if (self::holdsModels($nestedValue)) {
                return true;
            }
        }

        return false;
    }

    /**
     * A column name that resolves to a relation method logs the related model
     * whole. Only a method whose declared return type is a Relation counts, so
     * no model method is called to find out.
     */
    private function namesARelation(Model $model, string $column): bool
    {
        return self::typedRelationMethod($model, $column) !== null;
    }

    /**
     * The relation method a path segment names (Spatie's own lookup: as
     * written, snake_case or camelCase), when its declared return type is a
     * Relation. Only such a method is ever called: an untyped or other method
     * (`delete`, `touch`, `replicate`) is never run to find out.
     */
    private static function typedRelationMethod(Model $model, string $segment): ?string
    {
        $methodName = ChangeDetector::resolveRelationName($model, $segment);

        if (! method_exists($model, $methodName)) {
            return null;
        }

        $returnType = (new ReflectionMethod($model, $methodName))->getReturnType();

        if (! $returnType instanceof ReflectionNamedType || ! is_a($returnType->getName(), Relation::class, true)) {
            return null;
        }

        return $methodName;
    }
}
