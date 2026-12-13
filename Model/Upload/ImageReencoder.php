<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Upload;

/**
 * Content Disarm & Reconstruction for images: decode to pixels and encode a brand-new file.
 * Anything that is not pixel data (appended PHP, comment-chunk payloads, polyglot trailers, EXIF tricks) is dropped.
 */
class ImageReencoder
{
    public function isAvailable(): bool
    {
        return function_exists('imagecreatefromstring');
    }

    /**
     * @return string|null re-encoded binary, or null if the image cannot be safely rebuilt
     */
    public function reencode(string $binary, string $mimeType, int $maxMegapixels): ?string
    {
        $info = @getimagesizefromstring($binary);
        if (!$info || ($info[0] * $info[1]) > $maxMegapixels * 1000000 || $info[0] <= 0 || $info[1] <= 0) {
            return null;
        }
        $image = @imagecreatefromstring($binary);
        if ($image === false) {
            return null;
        }
        ob_start();
        try {
            $ok = match (strtolower($mimeType)) {
                'image/png' => $this->png($image),
                'image/gif' => imagegif($image),
                'image/webp' => function_exists('imagewebp') && imagewebp($image, null, 90),
                'image/jpeg', 'image/pjpeg' => imagejpeg($image, null, 92),
                default => false,
            };
            $output = (string)ob_get_contents();
        } finally {
            ob_end_clean();
            unset($image); // GdImage is freed automatically (imagedestroy() is deprecated in PHP 8.5)
        }
        return $ok && $output !== '' ? $output : null;
    }

    private function png(\GdImage $image): bool
    {
        imagealphablending($image, false);
        imagesavealpha($image, true);
        return imagepng($image, null, 6);
    }
}
