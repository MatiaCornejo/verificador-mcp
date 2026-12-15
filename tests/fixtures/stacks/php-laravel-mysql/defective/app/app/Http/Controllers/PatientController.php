<?php
namespace App\Http\Controllers;

use Illuminate\Support\Facades\Log;

class PatientController
{
    public function show(int $id)
    {
        $patient = Patient::find($id);
        Log::info('patient read', ['email' => $patient->email]);
        return response()->json(['id' => $id]);
    }
}
