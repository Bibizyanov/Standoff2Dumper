# Standoff2Dumper

Дампер IL2CPP для Standoff 2 на Android ARM64

Нужен только `libunity.so` из игры, метаданные дампер достанет сам

## Запуск

Установи Python 3.11 и .NET Runtime x64 под свою сборку (6.0 или 7.0)  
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

[**dump.cs**](docs/dump.png)

![Instance из dump.cs](docs/dump.png)

В папке с дампом также будут `DummyDll`, `il2cpp.h`, `script.json` и `stringliteral.json`  
Восстановленный `global-metadata.dat` лежит в `.metadata`

<details>
<summary>Сборка и тесты</summary>

Из корня проекта

```powershell
dotnet publish .\Il2CppDumper\Il2CppDumper.csproj -c Release -f net6.0 -o .\publish\net6.0
dotnet publish .\Il2CppDumper\Il2CppDumper.csproj -c Release -f net7.0 -o .\publish\net7.0
.\publish\net7.0\Il2CppDumper.exe --self-test
```

Проверка API и профиля на своей библиотеке

```powershell
.\publish\net7.0\Il2CppDumper.exe --self-test .\libunity.so --test-profile .\libunity.so
```

</details>
# Authors and Thanks belong to 
- Bibizyanov (@ob1zyan)
- Michael Dumper for 0.36.0 dumper included.
- Claude for fix to 1.1.0
- ChatGPT for start developing
- Alogen for 0.37.0 and upper versions

Developer Channel: @pub_Dumper
