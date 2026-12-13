<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

use Psr\Log\LoggerInterface;

/**
 * Runs work after the response has been sent, so the response time cannot reveal whether an order matched
 * (sending an email takes far longer than not sending one). Needs PHP-FPM; with other SAPIs the client waits
 * for the job and the timing difference remains.
 */
class ShutdownRunner implements DeferredRunnerInterface
{
    public function __construct(private readonly LoggerInterface $logger)
    {
    }

    public function run(callable $job): void
    {
        $logger = $this->logger;
        register_shutdown_function(static function () use ($job, $logger): void {
            ignore_user_abort(true);
            if (function_exists('fastcgi_finish_request')) {
                while (ob_get_level() > 0) {
                    @ob_end_flush();
                }
                fastcgi_finish_request();
            }
            try {
                $job();
            } catch (\Throwable $e) {
                $logger->error('magesentinel_shield deferred guest order job failed: ' . get_class($e));
            }
        });
    }
}
