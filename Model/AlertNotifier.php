<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;
use Magento\Framework\App\Area;
use Magento\Framework\HTTP\Client\CurlFactory;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Notification\NotifierInterface;
use Magento\Framework\Translate\Inline\StateInterface;
use Magento\Store\Model\Store;
use Psr\Log\LoggerInterface;

/**
 * Fans security alerts out to the admin notification inbox, email and an optional HTTPS webhook (SOC/Slack/Teams).
 */
class AlertNotifier
{
    private const THROTTLE_SECONDS = 900;

    public function __construct(
        private readonly Config $config,
        private readonly StateStoreInterface $store,
        private readonly NotifierInterface $notifier,
        private readonly TransportBuilder $transportBuilder,
        private readonly StateInterface $inlineTranslation,
        private readonly CurlFactory $curlFactory,
        private readonly Sanitizer $sanitizer,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @param string $dedupeKey identical keys are throttled for 15 minutes
     * @param bool $adminInbox also add a critical admin notification
     */
    public function notify(string $title, string $body, string $dedupeKey = '', bool $adminInbox = true): void
    {
        $title = $this->sanitizer->clean($title, 200);
        $body = $this->sanitizer->clean($body, 8000);
        $throttleKey = 'alert_' . sha1($dedupeKey !== '' ? $dedupeKey : $title);
        if (!$this->store->add($throttleKey, '1', self::THROTTLE_SECONDS)) {
            return;
        }

        $this->logger->critical('magesentinel_shield alert: ' . $title, ['body' => $body]);

        if ($adminInbox) {
            try {
                $this->notifier->addCritical('[MageSentinel Shield] ' . $title, $body);
            } catch (\Throwable $e) {
                $this->logger->error('magesentinel_shield admin notification failed: ' . $this->sanitizer->clean($e->getMessage()));
            }
        }
        $this->sendEmail($title, $body);
        $this->sendWebhook($title, $body);
    }

    private function sendEmail(string $title, string $body): void
    {
        $email = $this->config->getAlertEmail();
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return;
        }
        $this->inlineTranslation->suspend();
        try {
            $this->transportBuilder
                ->setTemplateIdentifier('magesentinel_shield_alert')
                ->setTemplateOptions(['area' => Area::AREA_ADMINHTML, 'store' => Store::DEFAULT_STORE_ID])
                ->setTemplateVars(['alert_title' => $title, 'alert_body' => $body])
                ->setFromByScope('general')
                ->addTo($email)
                ->getTransport()
                ->sendMessage();
        } catch (\Throwable $e) {
            $this->logger->error('magesentinel_shield alert email failed: ' . $this->sanitizer->clean($e->getMessage()));
        } finally {
            $this->inlineTranslation->resume();
        }
    }

    private function sendWebhook(string $title, string $body): void
    {
        $url = $this->config->getWebhookUrl();
        if ($url === '') {
            return;
        }
        try {
            $curl = $this->curlFactory->create();
            $curl->setTimeout(3);
            $curl->addHeader('Content-Type', 'application/json');
            $curl->post($url, (string)json_encode(['text' => "[MageSentinel Shield] {$title}\n{$body}"]));
        } catch (\Throwable $e) {
            $this->logger->error('magesentinel_shield webhook failed: ' . $this->sanitizer->clean($e->getMessage()));
        }
    }
}
