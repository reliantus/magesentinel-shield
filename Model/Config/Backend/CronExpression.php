<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Config\Backend;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Exception\LocalizedException;

/**
 * Validates a standard 5-field cron expression before it is saved.
 */
class CronExpression extends Value
{
    private const FIELD = '(?:\*|\d{1,2}(?:-\d{1,2})?)(?:\/\d{1,2})?';

    public function beforeSave()
    {
        $value = self::normalize((string)$this->getValue());
        if ($value === null) {
            throw new LocalizedException(
                __('"%1" is not a valid 5-field cron expression (e.g. "17 2 * * *").', (string)$this->getValue())
            );
        }
        $this->setValue($value);
        return parent::beforeSave();
    }

    /** Returns the expression with collapsed whitespace, or null when it is not a valid 5-field expression. */
    public static function normalize(string $expression): ?string
    {
        $value = trim((string)preg_replace('/\s+/', ' ', $expression));
        $field = self::FIELD . '(?:,' . self::FIELD . ')*';
        return preg_match('#^' . $field . '(?: ' . $field . '){4}$#', $value) ? $value : null;
    }
}
