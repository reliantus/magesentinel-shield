<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;

/**
 * Handles a guest order lookup in "email link" mode. The visitor is always told the same thing; this class
 * quietly checks the details and, only if they match, emails a link to the address already on the order.
 */
class LookupHandler
{
    /** At most one email per order within this window, so the form cannot be used to mail-bomb a customer. */
    private const EMAIL_THROTTLE_SECONDS = 120;

    public function __construct(
        private readonly OrderFinder $finder,
        private readonly AccessToken $tokens,
        private readonly AccessMailer $mailer,
        private readonly DeferredRunnerInterface $runner,
        private readonly StateStoreInterface $store,
        private readonly EventLogger $eventLogger,
        private readonly Config $config
    ) {
    }

    /**
     * @param array{order_id: string, lastname: string, type: string, email: string, zip: string} $input
     */
    public function schedule(array $input, string $clientIp): void
    {
        $this->runner->run(function () use ($input, $clientIp): void {
            $this->process($input, $clientIp);
        });
    }

    /**
     * @param array{order_id: string, lastname: string, type: string, email: string, zip: string} $input
     * @return bool true when a link was emailed
     */
    public function process(array $input, string $clientIp): bool
    {
        $order = $this->finder->findMatching($input);
        if ($order === null) {
            return false;
        }
        $email = trim((string)$order->getCustomerEmail());
        $incrementId = (string)$order->getIncrementId();
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)
            || !$this->store->add('goa_' . sha1($incrementId . '|' . $order->getStoreId()), '1', self::EMAIL_THROTTLE_SECONDS)
        ) {
            return false;
        }
        $ttlMinutes = $this->config->getGuestOrderLinkMinutes();
        $token = $this->tokens->create($incrementId, (int)$order->getStoreId(), $ttlMinutes * 60);
        $this->mailer->send($order, $email, $token, $ttlMinutes);
        // A correct guess is worth knowing about: the real customer receives an email they did not ask for.
        $this->eventLogger->record('guest_order', 'GOA-LINK', 'low', 0, 'emailed', $clientIp, null, ['order' => $incrementId]);
        return true;
    }
}
