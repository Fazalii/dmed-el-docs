# DMED El-Docs

Локальный сайт для просмотра одностраничного PDF по PIN-коду. Повторный вход запоминается в профиле браузера.

## Запуск

1. Задайте четырёхзначный PIN в переменной окружения `DMED_PIN` или в файле `.dmed-pin` в корне проекта.
2. Поместите одностраничный файл в `output/pdf/DMED - one page A4.pdf` и его изображение в `output/pdf/dmed-page.png`.
3. Запустите `node server.js` и откройте [локальный сайт](http://127.0.0.1:8765/).

Для получения изображения из одностраничного PDF можно использовать Poppler.

```sh
pdftoppm -r 160 -png -singlefile "output/pdf/DMED - one page A4.pdf" "output/pdf/dmed-page"
```
