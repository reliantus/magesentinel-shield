<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Logger\Processor;

use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;

/**
 * Registered on EVERY Magento logger. Breaks the "log poisoning -> file inclusion" primitive used by
 * StyleSmuggler (CVE-2026-75650) and older LFI chains: attacker text written to var/log/*.log can no
 * longer contain a PHP open tag or a template directive, so including that log later executes nothing.
 */
class PayloadNeutralizer implements ProcessorInterface
{
    private const SEARCH = ['<?', '{{', '}}'];
    private const REPLACE = ['<\\?', '{ {', '} }'];
    private const MAX_DEPTH = 6;

    public function __invoke(LogRecord $record): LogRecord
    {
        $message = $this->neutralize($record->message);
        $context = $this->walk($record->context, 0);
        $extra = $this->walk($record->extra, 0);
        if ($message === $record->message && $context === $record->context && $extra === $record->extra) {
            return $record;
        }
        return $record->with(message: $message, context: $context, extra: $extra);
    }

    private function neutralize(string $value): string
    {
        if (!str_contains($value, '<?') && !str_contains($value, '{{') && !str_contains($value, '}}')) {
            return $value;
        }
        return str_replace(self::SEARCH, self::REPLACE, $value);
    }

    private function walk(array $data, int $depth): array
    {
        if ($depth > self::MAX_DEPTH) {
            return $data;
        }
        foreach ($data as $key => $value) {
            if (is_string($value)) {
                $data[$key] = $this->neutralize($value);
            } elseif (is_array($value)) {
                $data[$key] = $this->walk($value, $depth + 1);
            } elseif ($value instanceof \Throwable && $this->throwableCarriesPayload($value)) {
                $data[$key] = [
                    'class' => get_class($value),
                    'message' => $this->neutralize($value->getMessage()),
                    'code' => $value->getCode(),
                    'file' => $value->getFile() . ':' . $value->getLine(),
                    'trace' => $this->neutralize($value->getTraceAsString()),
                ];
            }
        }
        return $data;
    }

    private function throwableCarriesPayload(\Throwable $e): bool
    {
        for ($current = $e, $i = 0; $current !== null && $i < 5; $current = $current->getPrevious(), $i++) {
            $text = $current->getMessage() . $current->getTraceAsString();
            if (str_contains($text, '<?') || str_contains($text, '{{')) {
                return true;
            }
        }
        return false;
    }
}
