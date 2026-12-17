# Standoff2Dumper

Дампер IL2CPP для Standoff 2 на Android ARM64

Нужен только `libunity.so` из игры, метаданные дампер достанет сам

## Запуск

Установи Python 3.11 и .NET 7 Runtime x64  
Распакуй архив и поставь зависимости

```powershell
python -m pip install numpy pyelftools "capstone>=5,<6"
```

Открой `Il2CppDumper.exe` и выбери библиотеку  
Результат будет в папке `dump` рядом с exe

Если нужны только адреса IL2CPP, запусти из PowerShell

```powershell
.\Il2CppDumper.exe --api-only .\libunity.so
```

## Примеры из 1.2.0

[**api-il2cpp.txt**](docs/api.png)

![Функции IL2CPP](docs/api.png)

`wrapper` и `internal` — RVA обёртки и реализации  
Пустая ячейка означает, что адрес не найден  
Имена скрытых функций восстановлены по инструкциям ARM64 и могут быть неточными

[**dump.cs**](docs/dump.png)

![Instance из dump.cs](docs/dump.png)

В папке с дампом также будут `DummyDll`, `il2cpp.h`, `script.json` и `stringliteral.json`  
Восстановленный `global-metadata.dat` лежит в `.metadata`

<details>
<summary>Сборка и тесты</summary>

Из корня проекта

```powershell
dotnet publish .\Il2CppDumper\Il2CppDumper.csproj -c Release -f net7.0 -o .\publish
.\publish\Il2CppDumper.exe --self-test
```

Проверка API и профиля на своей библиотеке

```powershell
.\publish\Il2CppDumper.exe --self-test .\libunity.so --test-profile .\libunity.so
```

</details>
