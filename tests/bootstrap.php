<?php

require __DIR__ . '/../vendor/autoload.php';

if (!function_exists('env')) {
    /**
     * Minimal stand-in for Laravel's env() so config/jwt.php loads outside Laravel.
     *
     * @param string $key
     * @param mixed  $default
     *
     * @return mixed
     */
    function env($key, $default = null)
    {
        $value = getenv($key);

        return $value === false ? $default : $value;
    }
}
