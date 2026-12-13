<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Plugin;

use Magento\Sales\Block\Widget\Guest\Form;

/**
 * Magento's guest lookup template has no slot for extra form elements, and copying the template into this module
 * would freeze Magento's markup. The reCAPTCHA block is declared as a child in layout; this places its HTML inside
 * the form, just above the submit button.
 */
class GuestFormCaptchaPlugin
{
    public function afterToHtml(Form $subject, string $html): string
    {
        $captcha = trim((string)$subject->getChildHtml('recaptcha'));
        if ($captcha === '') {
            return $html;
        }
        $toolbar = '<div class="actions-toolbar">';
        $position = strpos($html, $toolbar);
        if ($position === false) {
            $position = strripos($html, '</form>');
        }
        return $position === false ? $html : substr($html, 0, $position) . $captcha . substr($html, $position);
    }
}
