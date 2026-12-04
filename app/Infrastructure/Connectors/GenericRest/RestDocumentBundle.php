<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Infrastructure\Http\Api\OpenApiDocumentReferences;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\SafeHttpClient;
use Illuminate\Http\UploadedFile;
use InvalidArgumentException;
use ZipArchive;

/** Read uploaded descriptions in memory without extracting archive paths. */
final readonly class RestDocumentBundle
{
    public const ORIGIN = 'https://gateway-upload.invalid';

    public function __construct(private OpenApiOperationCatalog $catalog) {}

    public static function capacity(): int
    {
        return min(SafeHttpClient::bufferedResponseCeilingBytes(), max(1024, (int) config('bridge.http.api_document_max_bytes', 2097152)));
    }

    /** @return array{entry:string,document:string,files:array<string,string>} */
    public function read(UploadedFile $file, ?string $entry = null): array
    {
        $remaining = self::capacity();
        if ($file->getSize() > $remaining) {
            OpenApiDocumentReferences::unavailable();
        }
        $name = $file->getClientOriginalName();
        if (strtolower(pathinfo($name, PATHINFO_EXTENSION)) !== 'zip') {
            $document = $file->getContent();
            if (strlen($document) > $remaining) {
                OpenApiDocumentReferences::unavailable();
            }
            $this->catalog->parse($document);

            return ['entry' => $this->path($name), 'document' => $document, 'files' => []];
        }
        if (! class_exists(ZipArchive::class)) {
            throw new InvalidArgumentException('ZIP reading is unavailable; upload a standalone JSON or YAML description.');
        }
        $archive = new ZipArchive;
        if ($archive->open($file->getPathname(), ZipArchive::RDONLY) !== true) {
            throw new InvalidArgumentException('The uploaded description archive could not be opened.');
        }
        $files = [];
        try {
            for ($i = 0; $i < $archive->numFiles; $i++) {
                $stat = $archive->statIndex($i);
                if ($stat === false) {
                    throw new InvalidArgumentException('An archive entry is unavailable.');
                }
                if (str_ends_with($stat['name'], '/') || ! in_array(strtolower(pathinfo($stat['name'], PATHINFO_EXTENSION)), ['json', 'yaml', 'yml'], true)) {
                    continue;
                }
                $path = $this->path($stat['name']);
                if (isset($files[$path]) || $stat['size'] > $remaining) {
                    OpenApiDocumentReferences::unavailable();
                }
                $bytes = $archive->getFromIndex($i, $stat['size'] + 1);
                if ($bytes === false || strlen($bytes) !== $stat['size']) {
                    throw new InvalidArgumentException('A description archive entry is incomplete.');
                }
                $remaining -= strlen($bytes);
                $files[$path] = $bytes;
            }
        } finally {
            $archive->close();
        }
        if ($entry !== null && trim($entry) !== '') {
            $entry = $this->path($entry);
        } else {
            // Detect the unique actual OpenAPI root instead of requiring a
            // naming convention or silently selecting one of several APIs.
            $roots = [];
            foreach ($files as $path => $bytes) {
                try {
                    $this->catalog->parse($bytes);
                    $roots[] = $path;
                } catch (InvalidArgumentException) {
                    continue;
                }
            }
            $entry = count($roots) === 1 ? $roots[0] : null;
        }
        if ($entry === null || ! isset($files[$entry])) {
            throw new InvalidArgumentException('Select the root OpenAPI document inside the archive.');
        }
        $document = $files[$entry];
        $this->catalog->parse($document);
        unset($files[$entry]);

        return ['entry' => $entry, 'document' => $document, 'files' => $files];
    }

    private function path(string $path): string
    {
        if ($path === '' || str_starts_with($path, '/') || preg_match('/[\x00-\x1f\x7f\\\\?#%]/', $path) === 1
            || preg_match('~(?:^|/)(?:\.{1,2}|)(?:/|$)~', $path) === 1) {
            throw new InvalidArgumentException('Archive description path is invalid.');
        }

        return $path;
    }

    public static function uri(string $path): string
    {
        return self::ORIGIN.'/'.implode('/', array_map('rawurlencode', explode('/', $path)));
    }
}
