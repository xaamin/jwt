<?php

namespace Xaamin\Jwt\Validation;

use Xaamin\Jwt\Support\Date;
use Xaamin\Jwt\Constants\JwtOptions;
use Xaamin\Jwt\Exceptions\TokenExpiredException;
use Xaamin\Jwt\Exceptions\TokenInvalidException;
use Xaamin\Jwt\Exceptions\TokenBeforeValidException;

class PayloadValidation extends Validator
{
    /**
     * @var int
     */
    protected $refreshTtl = JwtOptions::REFRESH_TTL;

    /**
     * @var bool
     */
    protected $refreshFlow = false;

    /**
     * Run the validations on the payload array.
     *
     * @param array<string,mixed> $value
     * @param string[]|array<void> $except
     *
     * @return void
     */
    public function check($value, array $except = [])
    {
        $this->validateStructure($value);

        if (!$this->refreshFlow) {
            $this->validateTimestamps($value, $except);
        } else {
            $this->validateRefresh($value);
        }
    }

    /**
     * Ensure the payload contains the required claims and
     * the claims have the relevant type.
     *
     * @param array<string,mixed> $payload
     *
     * @throws TokenInvalidException
     *
     * @return bool
     */
    protected function validateStructure(array $payload)
    {
        if (count(array_diff(JwtOptions::$requiredClaims, array_keys($payload))) !== 0) {
            throw new TokenInvalidException('Jwt payload does not contain the required claims');
        }

        return true;
    }

    /**
     * Validate the payload timestamps.
     *
     * @param array<string,mixed> $payload
     * @param string[]|array<void> $except
     *
     * @throws TokenExpiredException
     * @throws TokenInvalidException
     * @throws TokenBeforeValidException
     *
     * @return bool
     */
    protected function validateTimestamps(array $payload, array $except = [])
    {
        if (!in_array('nbf', $except) && isset($payload['nbf']) && Date::isFuture($this->timestamp($payload, 'nbf'))) {
            throw new TokenBeforeValidException('Not Before (nbf) timestamp cannot be in the future');
        }

        if (!in_array('iat', $except) && isset($payload['iat']) && Date::isFuture($this->timestamp($payload, 'iat'))) {
            throw new TokenBeforeValidException('Issued At (iat) timestamp cannot be in the future');
        }

        if (!in_array('exp', $except) && isset($payload['exp']) && Date::isPast($this->timestamp($payload, 'exp'))) {
            throw new TokenExpiredException('Token has expired');
        }

        return true;
    }

    /**
     * Check the token in the refresh flow context.
     *
     * @param array<string,mixed> $payload
     *
     * @throws TokenExpiredException
     *
     * @return bool
     */
    protected function validateRefresh(array $payload)
    {
        if ($this->refreshTtl === null) {
            return true;
        }

        if (isset($payload['iat']) && Date::isPast($this->timestamp($payload, 'iat') + $this->refreshTtl * 60)) {
            throw new TokenExpiredException('Token has expired and can no longer be refreshed');
        }

        return true;
    }

    /**
     * Set the refresh ttl.
     *
     * @param int $ttl
     *
     * @return PayloadValidation
     */
    public function setRefreshTtl($ttl)
    {
        $this->refreshTtl = $ttl;

        return $this;
    }

    /**
     * Set the refresh flow flag.
     *
     * @param bool $refreshFlow
     *
     * @return PayloadValidation
     */
    public function setRefreshFlow($refreshFlow = true)
    {
        $this->refreshFlow = $refreshFlow;

        return $this;
    }

    /**
     * Read a NumericDate claim, rejecting values that are not numbers.
     *
     * @param array<string,mixed> $payload
     * @param string $claim
     *
     * @throws TokenInvalidException
     *
     * @return int
     */
    protected function timestamp(array $payload, $claim)
    {
        $value = $payload[$claim];

        if (!is_int($value) && !is_float($value) && !(is_string($value) && is_numeric($value))) {
            throw new TokenInvalidException("Invalid ({$claim}) timestamp");
        }

        return intval($value);
    }
}
